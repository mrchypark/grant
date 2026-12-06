package grant

import (
	"context"
	_ "embed"
	"encoding/json"
	"strings"
	"unicode/utf8"
)

const membershipSelectionMaxIDs = 5000
const membershipSelectionMaxBytes = 48 * 1024

type MembershipIdentitySource struct {
	Provider      string `json:"provider"`
	Issuer        string `json:"issuer"`
	CollectionID  string `json:"collectionId"`
	SubjectPrefix string `json:"subjectPrefix,omitempty"`
}

type MembershipSelectionInput struct {
	ActorUserID               string
	Source                    MembershipIdentitySource
	AuthorizedSubjectIDs      []string
	SelectedOrganizationID    string
	SubjectIDs                []string
	RequireSharedOrganization *bool
}

// Memberships maps organization IDs to indices in the complete SubjectIDs array.
type MembershipSelection struct {
	SubjectIDs  []string         `json:"subjectIds"`
	Memberships map[string][]int `json:"memberships"`
}

//go:embed store_membership_selection.sql
var membershipSelectionSQL string

func membershipSelectionText(value string, max int) bool {
	return len(value) <= max && utf8.ValidString(value) && !strings.ContainsFunc(value, func(r rune) bool { return r < 32 || r == 127 })
}

func (s *Store) SelectMembershipSubjects(ctx context.Context, in MembershipSelectionInput) (MembershipSelection, error) {
	if in.AuthorizedSubjectIDs == nil || len(in.AuthorizedSubjectIDs) > membershipSelectionMaxIDs {
		return MembershipSelection{}, serviceError(503, "complete bounded membership authority scope required")
	}
	if in.ActorUserID == "" || in.Source.Provider == "" || !membershipSelectionText(in.ActorUserID, 256) || !membershipSelectionText(in.Source.Provider, 256) || !membershipSelectionText(in.Source.Issuer, 2048) || !membershipSelectionText(in.Source.CollectionID, 256) || !membershipSelectionText(in.Source.SubjectPrefix, 256) || !membershipSelectionText(in.SelectedOrganizationID, 256) || len(in.SubjectIDs) > membershipSelectionMaxIDs {
		return MembershipSelection{}, serviceError(400, "invalid bounded membership selection")
	}
	for _, id := range append(append([]string{}, in.AuthorizedSubjectIDs...), in.SubjectIDs...) {
		if id == "" || !membershipSelectionText(id, 1024) {
			return MembershipSelection{}, serviceError(400, "invalid membership subject filter")
		}
	}
	var filter any
	authority, err := json.Marshal(in.AuthorizedSubjectIDs)
	if err != nil {
		return MembershipSelection{}, err
	}
	if in.SubjectIDs != nil {
		encoded, err := json.Marshal(in.SubjectIDs)
		if err != nil {
			return MembershipSelection{}, err
		}
		filter = string(encoded)
	}
	// One statement observes identity mapping, shared membership and projection together.
	requireShared := 1
	if in.RequireSharedOrganization != nil && !*in.RequireSharedOrganization {
		requireShared = 0
	}
	rows, err := s.Query(ctx, ReadStrong, membershipSelectionSQL,
		in.Source.SubjectPrefix, in.Source.Provider, in.Source.Issuer, in.Source.CollectionID, in.ActorUserID,
		requireShared, in.ActorUserID,
		string(authority), in.SelectedOrganizationID, in.SelectedOrganizationID, filter, filter,
		membershipSelectionMaxIDs+1, membershipSelectionMaxBytes+1,
		membershipSelectionMaxIDs, membershipSelectionMaxBytes, membershipSelectionMaxBytes)
	if err != nil {
		return MembershipSelection{}, err
	}
	if len(rows) != 1 || rows[0]["selection"] == nil {
		return MembershipSelection{}, serviceError(503, "membership selection limit exceeded")
	}
	raw := rowString(rows[0], "selection")
	if raw == "" || len(raw) > membershipSelectionMaxBytes {
		return MembershipSelection{}, serviceError(503, "membership selection byte limit exceeded")
	}
	var out MembershipSelection
	if err := json.Unmarshal([]byte(raw), &out); err != nil || out.SubjectIDs == nil || out.Memberships == nil {
		return MembershipSelection{}, serviceError(503, "invalid membership selection result")
	}
	return out, nil
}
