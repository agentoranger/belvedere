package store

import (
	"context"
	"database/sql"
)

// SQLite takes longer to compile a lookup than to run it. The statements
// that every request of a tablet or of the staff pages runs, and those a
// transaction runs for every person or visit, are therefore compiled once
// for each connection and kept. Only a text that is a constant is kept: one
// built for its request would stay for as long as the service runs.

// keptStatement names a statement the store keeps: a handle and a text.
type keptStatement struct {
	db    *sql.DB
	query string
}

// statement returns a handle's kept statement for a text, compiling it on
// first use. It takes a connection of the handle to do so, which a write
// transaction's caller does not have to give (see compiled).
func (s *Store) statement(ctx context.Context, db *sql.DB, query string) (*sql.Stmt, error) {
	key := keptStatement{db, query}
	if made, ok := s.kept.Load(key); ok {
		return made.(*sql.Stmt), nil
	}
	made, err := db.PrepareContext(ctx, query)
	if err != nil {
		return nil, err
	}
	// Two requests may compile a text at the same time; the first stays.
	if first, loaded := s.kept.LoadOrStore(key, made); loaded {
		made.Close()
		return first.(*sql.Stmt), nil
	}
	return made, nil
}

// row is the read pool's QueryRowContext with a kept statement. A text that
// does not compile is left to the pool, whose row carries the error.
func (s *Store) row(ctx context.Context, query string, args ...any) *sql.Row {
	made, err := s.statement(ctx, s.read, query)
	if err != nil {
		return s.read.QueryRowContext(ctx, query, args...)
	}
	return made.QueryRowContext(ctx, args...)
}

// rows is the read pool's QueryContext with a kept statement.
func (s *Store) rows(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	made, err := s.statement(ctx, s.read, query)
	if err != nil {
		return nil, err
	}
	return made.QueryContext(ctx, args...)
}

// compiled is a write transaction that runs kept statements, and each
// text's own once however often a loop runs it.
type compiled struct {
	*sql.Tx
	store *Store
	made  map[string]*sql.Stmt
	// fresh holds the texts met for the first time. The transaction holds
	// the one write connection, so they are compiled for it alone, and to
	// keep once it has ended and the connection is free.
	fresh []string
}

// compiledTx is tx for a transaction whose statements are constants.
func (s *Store) compiledTx(ctx context.Context, fn func(tx *compiled) error) error {
	var c *compiled
	err := s.tx(ctx, func(tx *sql.Tx) error {
		c = &compiled{Tx: tx, store: s, made: map[string]*sql.Stmt{}}
		return fn(c)
	})
	if c != nil {
		for _, query := range c.fresh {
			// Keeping a text takes the connection once more. Behind another
			// writer the request would wait a second time, in a queue it has
			// left: the text is fresh again next time.
			if s.write.Stats().InUse > 0 {
				break
			}
			s.statement(ctx, s.write, query)
		}
	}
	return err
}

func (c *compiled) statement(ctx context.Context, query string) (*sql.Stmt, error) {
	if made, ok := c.made[query]; ok {
		return made, nil
	}
	var made *sql.Stmt
	if whole, ok := c.store.kept.Load(keptStatement{c.store.write, query}); ok {
		made = c.Tx.StmtContext(ctx, whole.(*sql.Stmt))
	} else {
		var err error
		if made, err = c.Tx.PrepareContext(ctx, query); err != nil {
			return nil, err
		}
		c.fresh = append(c.fresh, query)
	}
	c.made[query] = made
	return made, nil
}

func (c *compiled) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	made, err := c.statement(ctx, query)
	if err != nil {
		return nil, err
	}
	return made.ExecContext(ctx, args...)
}

// QueryRowContext leaves a text that does not compile to the transaction,
// whose row carries the error.
func (c *compiled) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	made, err := c.statement(ctx, query)
	if err != nil {
		return c.Tx.QueryRowContext(ctx, query, args...)
	}
	return made.QueryRowContext(ctx, args...)
}
