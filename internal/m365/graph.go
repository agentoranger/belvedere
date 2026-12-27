package m365

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync/atomic"
)

// Person is a user in the tenant, with the fields the registration reads.
type Person struct {
	// ID is the user's object ID, which does not change when the name does.
	ID string
	// Name is the display name, UPN the user principal name, and Mail the
	// email address, which not every user has.
	Name, UPN, Mail string
}

// maxPages bounds the pages read for one list, beyond any list Graph returns.
const maxPages = 100

// message is the request body of an email or a Teams notification, with its
// type. Its person is not to get it twice, so graph tells whether Microsoft
// may have it when no answer says so.
type message struct {
	kind string
	text []byte
}

// leastMessage is less than the bytes of any message.
const leastMessage = 128

// graph makes one Graph call with the registration's token. A path target is
// resolved against the cloud's Graph endpoint; a full URL (a next-page link)
// must point to that endpoint too, because the token is sent with it.
func (s *Service) graph(ctx context.Context, method, target string, body, into any, header ...string) error {
	token, err := s.Token(ctx)
	if err != nil {
		return err
	}
	s.mu.Lock()
	_, base := s.settings.addresses()
	current := s.token == token
	s.mu.Unlock()
	switch {
	case !current:
		// The registration was saved while the token was requested: the
		// token belongs to the earlier Graph endpoint, not to this one.
		return unavailable(errors.New("the registration changed during the call"))
	case strings.HasPrefix(target, "/"):
		target = base + "/v1.0" + target
	case !strings.HasPrefix(target, base+"/"):
		return unavailable(errors.New("the next page of a list is not on Microsoft Graph"))
	}
	var sent *bytes.Reader
	kind, client := "application/json", s.client
	// whole is true once a message was written to its connection. Microsoft
	// then has it, although no answer may say so, since the connection was
	// made for it: one kept from an earlier call may have broken unnoticed,
	// and what is written to it reaches nobody. Go calls a request written
	// while its end may wait in the connection's buffer. Messenger's buffer is
	// smaller than any message, whose end therefore goes out without it.
	var whole atomic.Bool
	switch body := body.(type) {
	case nil:
		sent = bytes.NewReader(nil)
	case message:
		sent, kind, client = bytes.NewReader(body.text), body.kind, s.messenger
		ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
			WroteRequest: func(wrote httptrace.WroteRequestInfo) { whole.Store(wrote.Err == nil) },
		})
	default:
		text, err := json.Marshal(body)
		if err != nil {
			return err
		}
		sent = bytes.NewReader(text)
	}
	request, err := http.NewRequestWithContext(ctx, method, target, sent)
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Accept", "application/json")
	if body != nil {
		request.Header.Set("Content-Type", kind)
	}
	for i := 0; i+1 < len(header); i += 2 {
		request.Header.Set(header[i], header[i+1])
	}
	var answer struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	raw := json.RawMessage{}
	status, headers, err := send(client, request, &raw)
	switch {
	case err != nil && (status == http.StatusAccepted || status == 0 && whole.Load()):
		// An acceptance that breaks off, which can be here before whole is
		// set, or no answer. An unreadable answer with any other status is not
		// Microsoft's.
		return &Unconfirmed{err}
	case err != nil:
		return err
	}
	if status < 200 || status > 299 {
		_ = json.Unmarshal(raw, &answer)
		// Discard a token that Graph rejects, so it is not sent again.
		if status == http.StatusUnauthorized {
			s.forget()
		}
		err := s.refusal(status, headers, answer.Error.Code, answer.Error.Message)
		if status == http.StatusGatewayTimeout {
			// The gateway passed the request on and gave up waiting.
			return &Unconfirmed{err}
		}
		return err
	}
	if into == nil || len(raw) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, into); err != nil {
		return unavailable(err)
	}
	return nil
}

// Members lists the users in a group, nested groups included, as Persons:
// all the registration may read about anyone. Over limit users, it returns
// ErrTooMany.
func (s *Service) Members(ctx context.Context, group string, limit int) ([]Person, error) {
	if !Identifier(group) {
		return nil, &Refused{Status: http.StatusBadRequest, Code: "not_a_group", Detail: "a group is named by its object ID"}
	}
	// Graph accepts the cast to microsoft.graph.user in the path only with
	// $count=true, which requires the ConsistencyLevel header on every page.
	next := "/groups/" + group + "/transitiveMembers/microsoft.graph.user?$select=id,displayName,userPrincipalName,mail&$top=999&$count=true"
	var people []Person
	for pages := 0; next != ""; pages++ {
		if pages == maxPages {
			return nil, unavailable(errors.New("a list of members has too many pages"))
		}
		var page struct {
			Value []struct {
				ID   string `json:"id"`
				Name string `json:"displayName"`
				UPN  string `json:"userPrincipalName"`
				Mail string `json:"mail"`
			} `json:"value"`
			Next string `json:"@odata.nextLink"`
		}
		if err := s.graph(ctx, http.MethodGet, next, nil, &page, "ConsistencyLevel", "eventual"); err != nil {
			return nil, err
		}
		for _, person := range page.Value {
			people = append(people, Person{ID: strings.ToLower(person.ID), Name: person.Name, UPN: person.UPN, Mail: person.Mail})
		}
		if len(people) > limit {
			return nil, ErrTooMany
		}
		next = page.Next
	}
	return people, nil
}

// MemberOf returns the groups, among those given, that the user belongs to,
// directly or through a nested group.
func (s *Service) MemberOf(ctx context.Context, person string, groups ...string) ([]string, error) {
	if !Identifier(person) {
		return nil, &Refused{Status: http.StatusBadRequest, Code: "not_a_person", Detail: "a person is named by their object ID"}
	}
	var answer struct {
		Value []string `json:"value"`
	}
	ask := map[string][]string{"groupIds": groups}
	if err := s.graph(ctx, http.MethodPost, "/users/"+person+"/checkMemberGroups", ask, &answer); err != nil {
		return nil, err
	}
	for i, group := range answer.Value {
		answer.Value[i] = strings.ToLower(group)
	}
	return answer.Value, nil
}

// SendMail submits a MIME message to be sent from mailbox and saved in its
// Sent Items. Exchange Online's role assignment for the mailbox decides
// whether it may; the token carries no Graph permission for it.
func (s *Service) SendMail(ctx context.Context, mailbox string, mime []byte) error {
	if !strings.Contains(mailbox, "@") {
		return &Refused{Status: http.StatusBadRequest, Code: "not_a_mailbox", Detail: "a mailbox is named by its address"}
	}
	// Graph expects MIME as base64 in a text/plain body.
	encoded := make([]byte, base64.StdEncoding.EncodedLen(len(mime)))
	base64.StdEncoding.Encode(encoded, mime)
	// Escaping keeps the address one path segment even with / ? # or %; a
	// name with an @ is never a dot segment.
	return s.graph(ctx, http.MethodPost, "/users/"+url.PathEscape(mailbox)+"/sendMail", message{"text/plain", encoded}, nil)
}
