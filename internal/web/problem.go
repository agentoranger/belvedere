package web

// Problem is the reason a form was rejected, worded for its page. A staff
// page shows a Problem's text and no other error's.
type Problem string

func (p Problem) Error() string { return string(p) }
