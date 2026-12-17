package connector

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"testing"

	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/pagination"
	rs "github.com/conductorone/baton-sdk/pkg/types/resource"
	"github.com/conductorone/baton-sdk/pkg/uhttp"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const testGroupID = "g1"

type fakeProfileGroupAPI struct {
	groupIDs  []string
	members   []string
	ignoreOps bool
	actions   []string
	lastBody  models.MsaEntityActionRequestV2
}

func noErr(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func wantCode(t *testing.T, err error, want codes.Code) {
	t.Helper()
	if got := status.Code(err); got != want {
		t.Fatalf("want code %v, got %v (err=%v)", want, got, err)
	}
}

func (f *fakeProfileGroupAPI) handler(t *testing.T) http.Handler {
	writeJSON := func(w http.ResponseWriter, code int, body any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		if err := json.NewEncoder(w).Encode(body); err != nil {
			t.Errorf("encode response: %v", err)
		}
	}
	apiError := func(code int, msg string) map[string]any {
		return map[string]any{"errors": []map[string]any{{"code": code, "message": msg}}}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/user-management/queries/groups/v1", func(w http.ResponseWriter, r *http.Request) {
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		end := min(offset+limit, len(f.groupIDs))
		writeJSON(w, http.StatusOK, map[string]any{
			"meta":      map[string]any{"pagination": map[string]any{"offset": offset, "limit": limit, "total": len(f.groupIDs)}},
			"resources": f.groupIDs[offset:end],
		})
	})
	mux.HandleFunc("/user-management/entities/groups/GET/v1", func(w http.ResponseWriter, r *http.Request) {
		var req models.MsaspecIdsRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode ids request: %v", err)
			return
		}
		groups := make([]map[string]any, 0, len(req.Ids))
		for _, id := range req.Ids {
			groups = append(groups, map[string]any{"id": id, "name": "group " + id})
		}
		writeJSON(w, http.StatusOK, map[string]any{"resources": groups})
	})
	mux.HandleFunc("/user-management/entities/group-users/GET/v1", func(w http.ResponseWriter, r *http.Request) {
		var req models.MsaspecIdsRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode ids request: %v", err)
			return
		}
		if req.Ids[0] != testGroupID {
			writeJSON(w, http.StatusNotFound, apiError(http.StatusNotFound, "NotFound"))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"resources": []map[string]any{{"group_id": testGroupID, "user_uuids": f.members}}})
	})
	mux.HandleFunc("/user-management/entities/group-users-actions/v1", func(w http.ResponseWriter, r *http.Request) {
		action := r.URL.Query().Get("action_name")
		f.actions = append(f.actions, action)
		if err := json.NewDecoder(r.Body).Decode(&f.lastBody); err != nil {
			t.Errorf("decode action request: %v", err)
			return
		}
		if f.lastBody.Ids[0] != testGroupID {
			writeJSON(w, http.StatusBadRequest, apiError(http.StatusBadRequest, "no profile group found for the provided IDs"))
			return
		}
		uuid := *f.lastBody.ActionParameters[0].Value
		if uuid == "ghost" {
			writeJSON(w, http.StatusBadRequest, apiError(http.StatusBadRequest, "invalid user ID: ghost"))
			return
		}
		if !f.ignoreOps {
			if action == profileGroupActionAddUsers {
				f.members = append(f.members, uuid)
			} else {
				f.members = slices.DeleteFunc(f.members, func(m string) bool { return m == uuid })
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"resources": []string{testGroupID}})
	})

	return mux
}

func newTestProfileGroupBuilder(t *testing.T, f *fakeProfileGroupAPI) *profileGroupResourceType {
	srv := httptest.NewTLSServer(f.handler(t))
	t.Cleanup(srv.Close)

	httpClient, err := uhttp.NewBaseHttpClientWithContext(context.Background(), srv.Client())
	noErr(t, err)

	return profileGroupBuilder(httpClient, srv.Listener.Addr().String())
}

func profileGroupGrantArgs(groupID, userID string) (*v2.Resource, *v2.Entitlement) {
	group := v2.Resource_builder{Id: v2.ResourceId_builder{ResourceType: resourceTypeProfileGroup.Id, Resource: groupID}.Build()}.Build()
	user := v2.Resource_builder{Id: v2.ResourceId_builder{ResourceType: resourceTypeUser.Id, Resource: userID}.Build()}.Build()

	return user, v2.Entitlement_builder{Resource: group}.Build()
}

func TestProfileGroupSync(t *testing.T) {
	ctx := context.Background()

	t.Run("list pages until the total is reached", func(t *testing.T) {
		f := &fakeProfileGroupAPI{}
		for i := range int(ResourcesPageSize) + 1 {
			f.groupIDs = append(f.groupIDs, fmt.Sprintf("g%d", i))
		}
		b := newTestProfileGroupBuilder(t, f)

		var got int
		token := ""
		for page := 0; ; page++ {
			if page > 2 {
				t.Fatal("list did not stop")
			}
			res, results, err := b.List(ctx, nil, rs.SyncOpAttrs{PageToken: pagination.Token{Token: token}})
			noErr(t, err)
			got += len(res)
			if results.NextPageToken == "" {
				break
			}
			token = results.NextPageToken
		}
		if got != len(f.groupIDs) {
			t.Fatalf("listed %d groups, want %d", got, len(f.groupIDs))
		}
	})

	t.Run("grants for a deleted group are NotFound", func(t *testing.T) {
		group, _ := rs.NewGroupResource("gone", resourceTypeProfileGroup, "gone", nil)
		_, _, err := newTestProfileGroupBuilder(t, &fakeProfileGroupAPI{}).Grants(ctx, group, rs.SyncOpAttrs{})
		wantCode(t, err, codes.NotFound)
	})
}

func TestProfileGroupGrantRevoke(t *testing.T) {
	ctx := context.Background()

	t.Run("grant of an existing member skips the write", func(t *testing.T) {
		f := &fakeProfileGroupAPI{members: []string{"u1"}}
		user, entitlement := profileGroupGrantArgs(testGroupID, "u1")

		annos, err := newTestProfileGroupBuilder(t, f).Grant(ctx, user, entitlement)
		noErr(t, err)
		if ok, _ := annos.Pick(&v2.GrantAlreadyExists{}); !ok {
			t.Fatal("expected GrantAlreadyExists")
		}
		if len(f.actions) != 0 {
			t.Fatalf("unexpected writes: %v", f.actions)
		}
	})

	t.Run("revoke of a non-member skips the write", func(t *testing.T) {
		f := &fakeProfileGroupAPI{}
		user, entitlement := profileGroupGrantArgs(testGroupID, "u1")

		annos, err := newTestProfileGroupBuilder(t, f).Revoke(ctx, v2.Grant_builder{Principal: user, Entitlement: entitlement}.Build())
		noErr(t, err)
		if ok, _ := annos.Pick(&v2.GrantAlreadyRevoked{}); !ok {
			t.Fatal("expected GrantAlreadyRevoked")
		}
		if len(f.actions) != 0 {
			t.Fatalf("unexpected writes: %v", f.actions)
		}
	})

	t.Run("grant adds the user and verifies", func(t *testing.T) {
		f := &fakeProfileGroupAPI{}
		user, entitlement := profileGroupGrantArgs(testGroupID, "u1")

		_, err := newTestProfileGroupBuilder(t, f).Grant(ctx, user, entitlement)
		noErr(t, err)
		if !slices.Equal(f.actions, []string{profileGroupActionAddUsers}) || !slices.Equal(f.members, []string{"u1"}) {
			t.Fatalf("actions=%v members=%v", f.actions, f.members)
		}
		if params := f.lastBody.ActionParameters; len(params) != 1 || *params[0].Name != "user_uuid" {
			t.Fatalf("action parameters = %+v", params)
		}
	})

	t.Run("a 200 that changes nothing fails closed", func(t *testing.T) {
		f := &fakeProfileGroupAPI{ignoreOps: true, members: []string{"u2"}}
		b := newTestProfileGroupBuilder(t, f)

		user, entitlement := profileGroupGrantArgs(testGroupID, "u1")
		_, err := b.Grant(ctx, user, entitlement)
		wantCode(t, err, codes.Unknown)

		user2, entitlement2 := profileGroupGrantArgs(testGroupID, "u2")
		_, err = b.Revoke(ctx, v2.Grant_builder{Principal: user2, Entitlement: entitlement2}.Build())
		wantCode(t, err, codes.Unknown)

		if !slices.Equal(f.actions, []string{profileGroupActionAddUsers, profileGroupActionRemoveUsers}) {
			t.Fatalf("want one write per call, got %v", f.actions)
		}
	})

	t.Run("deleted group: grant is NotFound, revoke is already revoked", func(t *testing.T) {
		b := newTestProfileGroupBuilder(t, &fakeProfileGroupAPI{})
		user, entitlement := profileGroupGrantArgs("missing", "u1")

		_, err := b.Grant(ctx, user, entitlement)
		wantCode(t, err, codes.NotFound)

		annos, err := b.Revoke(ctx, v2.Grant_builder{Principal: user, Entitlement: entitlement}.Build())
		noErr(t, err)
		if ok, _ := annos.Pick(&v2.GrantAlreadyRevoked{}); !ok {
			t.Fatal("expected GrantAlreadyRevoked for a deleted group")
		}
	})

	t.Run("unknown user is rejected", func(t *testing.T) {
		user, entitlement := profileGroupGrantArgs(testGroupID, "ghost")
		_, err := newTestProfileGroupBuilder(t, &fakeProfileGroupAPI{}).Grant(ctx, user, entitlement)
		wantCode(t, err, codes.InvalidArgument)
	})

	t.Run("non-user principals are rejected", func(t *testing.T) {
		_, entitlement := profileGroupGrantArgs(testGroupID, "u1")
		role := v2.Resource_builder{Id: v2.ResourceId_builder{ResourceType: resourceTypeRole.Id, Resource: "r"}.Build()}.Build()

		_, err := newTestProfileGroupBuilder(t, &fakeProfileGroupAPI{}).Grant(ctx, role, entitlement)
		wantCode(t, err, codes.InvalidArgument)
	})
}
