package m365

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
)

// Person is a user in the tenant, with the fields the registration reads.
type Person struct {
	// ID is the user's object ID, which does not change when the name does.
	ID string
	// Name is the display name, UPN the user principal name, and Mail the
	// email address, which not every user has.
	Name, UPN, Mail string
}

// maxPages is the maximum number of pages read for one list. A longer list
// is not something Microsoft Graph would return.
const maxPages = 100

// plain is a request body sent as text/plain. Every other body is sent as
// JSON.
type plain []byte

// graph makes one call to Microsoft Graph with the registration's token. A
// target that is a path is resolved against the cloud's Graph endpoint. A
// full URL (a list's next-page link) is requested only if it also points to
// that endpoint, because the token is sent with it.
func (s *Service) graph(ctx context.Context, method, target string, body, into any, header ...string) error {
	token, err := s.Token(ctx)
	if err != nil {
		return err
	}
	s.mu.Lock()
	_, base := s.settings.addresses()
	s.mu.Unlock()
	switch {
	case strings.HasPrefix(target, "/"):
		target = base + "/v1.0" + target
	case !strings.HasPrefix(target, base+"/"):
		return unavailable(errors.New("the next page of a list is not on Microsoft Graph"))
	}
	var sent *bytes.Reader
	kind := "application/json"
	switch body := body.(type) {
	case nil:
		sent = bytes.NewReader(nil)
	case plain:
		sent, kind = bytes.NewReader(body), "text/plain"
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
	status, headers, err := s.send(request, &raw)
	if err != nil {
		return err
	}
	if status < 200 || status > 299 {
		_ = json.Unmarshal(raw, &answer)
		// Discard a token that Graph rejects, so it is not sent again.
		if status == http.StatusUnauthorized {
			s.forget()
		}
		return s.refusal(status, headers, answer.Error.Code, answer.Error.Message)
	}
	if into == nil || len(raw) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, into); err != nil {
		return unavailable(err)
	}
	return nil
}

// Members lists the users in a group, including those in nested groups:
// each user's ID, display name, user principal name and email address,
// which is all the registration is permitted to read about anyone. If the
// group has more than limit users, Members returns ErrTooMany.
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

// SendMail submits a complete MIME message to Exchange Online, to be sent
// from the named mailbox and saved in its Sent Items. Exchange Online
// decides which mailboxes the registration may send as, through the role
// assigned to it for that mailbox. No Microsoft Graph permission is
// requested, and the token lists none for it.
func (s *Service) SendMail(ctx context.Context, mailbox string, message []byte) error {
	if !strings.Contains(mailbox, "@") {
		return &Refused{Status: http.StatusBadRequest, Code: "not_a_mailbox", Detail: "a mailbox is named by its address"}
	}
	// Graph expects MIME as base64 in a text/plain body.
	encoded := make([]byte, base64.StdEncoding.EncodedLen(len(message)))
	base64.StdEncoding.Encode(encoded, message)
	// Escaping keeps the address one segment of the path, even if it holds
	// a slash, a question mark, a number sign or a percent sign. A name
	// with an @ is never a segment of dots alone.
	return s.graph(ctx, http.MethodPost, "/users/"+url.PathEscape(mailbox)+"/sendMail", plain(encoded), nil)
}
