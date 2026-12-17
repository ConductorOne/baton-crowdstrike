package connector

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/uhttp"
	fClient "github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/gofalcon/falcon/models"
	httptransport "github.com/go-openapi/runtime/client"
	"github.com/go-openapi/strfmt"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	testGroupID = "g1"
	testCid     = "cid1"
)

type fakeProfileGroupAPI struct {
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
	writeJSON := func(w http.ResponseWriter, code int, body string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_, _ = w.Write([]byte(body))
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/user-management/entities/users/GET/v1", func(w http.ResponseWriter, r *http.Request) {
		var req models.MsaspecIdsRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode ids request: %v", err)
			return
		}
		if req.Ids[0] == "ghost" {
			writeJSON(w, http.StatusNotFound, `{"errors":[{"code":404,"message":"failed to get users by uuid(s)"}],"resources":[]}`)
			return
		}
		writeJSON(w, http.StatusOK, `{"resources":[{"uuid":"`+req.Ids[0]+`","cid":"`+testCid+`","uid":"x@example.com"}]}`)
	})
	mux.HandleFunc("/user-management/entities/group-users/GET/v1", func(w http.ResponseWriter, r *http.Request) {
		var req models.MsaspecIdsRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode ids request: %v", err)
			return
		}
		if req.Ids[0] != testGroupID {
			writeJSON(w, http.StatusBadRequest, `{"errors":[{"code":400,"message":"no profile group found for the provided IDs"}]}`)
			return
		}
		out, err := json.Marshal(map[string]any{"resources": []map[string]any{{"group_id": testGroupID, "user_uuids": f.members}}})
		if err != nil {
			t.Errorf("marshal members: %v", err)
			return
		}
		writeJSON(w, http.StatusOK, string(out))
	})
	mux.HandleFunc("/user-management/entities/group-users-actions/v1", func(w http.ResponseWriter, r *http.Request) {
		action := r.URL.Query().Get("action_name")
		f.actions = append(f.actions, action)
		if err := json.NewDecoder(r.Body).Decode(&f.lastBody); err != nil {
			t.Errorf("decode action request: %v", err)
			return
		}
		uuid := *f.lastBody.ActionParameters[1].Value
		if !f.ignoreOps {
			if action == profileGroupActionAddUsers {
				f.members = append(f.members, uuid)
			} else {
				f.members = slices.DeleteFunc(f.members, func(m string) bool { return m == uuid })
			}
		}
		writeJSON(w, http.StatusOK, `{"resources":["g1"]}`)
	})

	return mux
}

func newTestProfileGroupBuilder(t *testing.T, f *fakeProfileGroupAPI) *profileGroupResourceType {
	srv := httptest.NewTLSServer(f.handler(t))
	t.Cleanup(srv.Close)

	httpClient, err := uhttp.NewBaseHttpClientWithContext(context.Background(), srv.Client())
	noErr(t, err)

	host := srv.Listener.Addr().String()
	falcon := fClient.New(httptransport.NewWithClient(host, "/", []string{"https"}, srv.Client()), strfmt.Default)

	return profileGroupBuilder(falcon, httpClient, host)
}

func profileGroupGrantArgs(groupID, userID string) (*v2.Resource, *v2.Entitlement) {
	group := v2.Resource_builder{Id: v2.ResourceId_builder{ResourceType: resourceTypeProfileGroup.Id, Resource: groupID}.Build()}.Build()
	user := v2.Resource_builder{Id: v2.ResourceId_builder{ResourceType: resourceTypeUser.Id, Resource: userID}.Build()}.Build()

	return user, v2.Entitlement_builder{Resource: group}.Build()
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

	t.Run("grant adds the user with the user's cid and verifies", func(t *testing.T) {
		f := &fakeProfileGroupAPI{}
		user, entitlement := profileGroupGrantArgs(testGroupID, "u1")

		_, err := newTestProfileGroupBuilder(t, f).Grant(ctx, user, entitlement)
		noErr(t, err)
		if !slices.Equal(f.actions, []string{profileGroupActionAddUsers}) || !slices.Equal(f.members, []string{"u1"}) {
			t.Fatalf("actions=%v members=%v", f.actions, f.members)
		}
		if p := f.lastBody.ActionParameters[0]; *p.Name != "cid" || *p.Value != testCid {
			t.Fatalf("cid parameter = %s:%s", *p.Name, *p.Value)
		}
	})

	t.Run("a 200 that changes nothing fails closed", func(t *testing.T) {
		f := &fakeProfileGroupAPI{ignoreOps: true, members: []string{"u2"}}
		b := newTestProfileGroupBuilder(t, f)

		user, entitlement := profileGroupGrantArgs(testGroupID, "u1")
		if _, err := b.Grant(ctx, user, entitlement); err == nil {
			t.Fatal("expected grant error")
		}

		user2, entitlement2 := profileGroupGrantArgs(testGroupID, "u2")
		if _, err := b.Revoke(ctx, v2.Grant_builder{Principal: user2, Entitlement: entitlement2}.Build()); err == nil {
			t.Fatal("expected revoke error")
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

	t.Run("unknown user is NotFound", func(t *testing.T) {
		user, entitlement := profileGroupGrantArgs(testGroupID, "ghost")
		_, err := newTestProfileGroupBuilder(t, &fakeProfileGroupAPI{}).Grant(ctx, user, entitlement)
		wantCode(t, err, codes.NotFound)
	})

	t.Run("non-user principals are rejected", func(t *testing.T) {
		_, entitlement := profileGroupGrantArgs(testGroupID, "u1")
		role := v2.Resource_builder{Id: v2.ResourceId_builder{ResourceType: resourceTypeRole.Id, Resource: "r"}.Build()}.Build()

		_, err := newTestProfileGroupBuilder(t, &fakeProfileGroupAPI{}).Grant(ctx, role, entitlement)
		wantCode(t, err, codes.InvalidArgument)
	})
}
