package web

// Problem is the reason a form was rejected, worded for display on the page
// that holds the form. Every package that checks what a person entered
// returns one, so a staff page shows a Problem's text and no other error's.
type Problem string

func (p Problem) Error() string { return string(p) }
