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

// Person is someone of the tenant, as far as the registration reads them.
type Person struct {
	// ID is the person's object ID, which no change of name changes.
	ID string
	// Name is the display name, UPN the user principal name and Mail the
	// address, which not everyone has.
	Name, UPN, Mail string
}

// The most pages one list is read in: a list that goes on past them is not
// one Microsoft Graph would give.
const maxPages = 100

// plain is a body that is sent as the text it is, where every other body
// is sent as JSON.
type plain []byte

// graph makes one call to Microsoft Graph with the registration's token. A
// path is asked of the cloud's Graph; a whole address, which is what a list
// gives for its next page, is asked only where it leads there too, since
// the token goes with it.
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
		return unavailable(errors.New("a list's next page is not at Microsoft Graph"))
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
	status, err := s.send(request, &raw)
	if err != nil {
		return err
	}
	if status < 200 || status > 299 {
		_ = json.Unmarshal(raw, &answer)
		// A token Graph no longer takes is not offered a second time.
		if status == http.StatusUnauthorized {
			s.forget()
		}
		return refusal(status, answer.Error.Code, answer.Error.Message)
	}
	if into == nil || len(raw) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, into); err != nil {
		return unavailable(err)
	}
	return nil
}

// Members lists the people of a group, those of the groups inside it
// included: each person's ID, name, user principal name and address, which
// is all the registration is allowed to read of anyone. A group of more than limit
// people is not read: the answer is ErrTooMany.
func (s *Service) Members(ctx context.Context, group string, limit int) ([]Person, error) {
	if !Identifier(group) {
		return nil, &Refused{Status: http.StatusBadRequest, Code: "not_a_group", Detail: "a group is named by its object ID"}
	}
	// Counting is what makes Graph take the cast to people in the path, and
	// it asks for the header beside it on every page.
	next := "/groups/" + group + "/transitiveMembers/microsoft.graph.user?$select=id,displayName,userPrincipalName,mail&$top=999&$count=true"
	var people []Person
	for pages := 0; next != ""; pages++ {
		if pages == maxPages {
			return nil, unavailable(errors.New("a list of members that does not end"))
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

// MemberOf returns which of the groups named hold a person, directly or
// through a group inside them.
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

// SendMail hands Exchange Online a whole message, as MIME, to send as the
// mailbox named and to put among its sent items. What the registration may
// send as is Exchange Online's to say, by the role it was given there for
// that mailbox: no permission of Microsoft Graph is asked for, and a token
// names none for it.
func (s *Service) SendMail(ctx context.Context, mailbox string, message []byte) error {
	if mailbox == "" || strings.ContainsAny(mailbox, "/\\?#% ") {
		return &Refused{Status: http.StatusBadRequest, Code: "not_a_mailbox", Detail: "a mailbox is named by its address"}
	}
	// Graph takes MIME as base64 in a body it calls plain text.
	encoded := make([]byte, base64.StdEncoding.EncodedLen(len(message)))
	base64.StdEncoding.Encode(encoded, message)
	return s.graph(ctx, http.MethodPost, "/users/"+url.PathEscape(mailbox)+"/sendMail", plain(encoded), nil)
}
