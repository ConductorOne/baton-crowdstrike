package connector

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/conductorone/baton-sdk/pkg/pagination"
	rs "github.com/conductorone/baton-sdk/pkg/types/resource"
	"github.com/crowdstrike/gofalcon/falcon/client/hosts"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/go-openapi/swag/conv"
)

type fakeDeviceClient struct {
	ids        *hosts.QueryDevicesByFilterScrollOK
	idsErr     error
	details    *hosts.GetDeviceDetailsV2OK
	detailsErr error
	idsCalls   int

	idsParams     *hosts.QueryDevicesByFilterScrollParams
	detailsParams *hosts.GetDeviceDetailsV2Params
}

func (f *fakeDeviceClient) QueryDevicesByFilterScroll(params *hosts.QueryDevicesByFilterScrollParams, opts ...hosts.ClientOption) (*hosts.QueryDevicesByFilterScrollOK, error) {
	f.idsCalls++
	f.idsParams = params
	return f.ids, f.idsErr
}

func (f *fakeDeviceClient) GetDeviceDetailsV2(params *hosts.GetDeviceDetailsV2Params, opts ...hosts.ClientOption) (*hosts.GetDeviceDetailsV2OK, error) {
	f.detailsParams = params
	return f.details, f.detailsErr
}

func TestDeviceResource_Mapping(t *testing.T) {
	aid := "a1"

	dev := &models.DeviceapiDeviceSwagger{DeviceID: &aid, Hostname: "h"}
	res, err := deviceResource(dev)
	if err != nil {
		t.Fatalf("valid device: %v", err)
	}
	if res.Id.Resource != "a1" {
		t.Errorf("resource id = %q, want a1", res.Id.Resource)
	}
	if res.GetExternalId().GetId() != "a1" {
		t.Errorf("external id = %q, want a1", res.GetExternalId().GetId())
	}
	if res.DisplayName != "h" {
		t.Errorf("display name = %q, want h", res.DisplayName)
	}
	if res.Id.ResourceType != resourceTypeDevice.Id {
		t.Errorf("resource type = %q, want device", res.Id.ResourceType)
	}

	hostnameless := &models.DeviceapiDeviceSwagger{DeviceID: &aid}
	res, err = deviceResource(hostnameless)
	if err != nil {
		t.Fatalf("hostnameless device: %v", err)
	}
	if res.DisplayName != "a1" {
		t.Errorf("hostnameless display name = %q, want a1", res.DisplayName)
	}

	if _, err := deviceResource(&models.DeviceapiDeviceSwagger{}); err == nil || !strings.Contains(err.Error(), "missing device id") {
		t.Errorf("nil device id: want 'missing device id' error, got %v", err)
	}
}

// scrollOK builds a first-phase scroll response carrying the given AIDs and
// next-page cursor.
func scrollOK(ids []string, cursor string) *hosts.QueryDevicesByFilterScrollOK {
	ok := hosts.NewQueryDevicesByFilterScrollOK()
	paging := &models.DeviceapiDevicePaging{}
	if cursor != "" {
		paging.Offset = conv.Pointer(cursor)
	}
	ok.Payload = &models.DeviceapiDeviceResponse{
		Resources: ids,
		Meta:      &models.DeviceapiRequestMeta{Pagination: paging},
	}
	return ok
}

func TestDeviceList_TwoPhase(t *testing.T) {
	aid := "a1"
	ids := scrollOK([]string{aid}, "next1")
	details := hosts.NewGetDeviceDetailsV2OK()
	details.Payload = &models.DeviceapiDeviceDetailsResponseSwagger{Resources: []*models.DeviceapiDeviceSwagger{{DeviceID: &aid, Hostname: "h"}}}

	fake := &fakeDeviceClient{ids: ids, details: details}
	d := &deviceResourceType{resourceType: resourceTypeDevice, client: fake}

	rv, results, err := d.List(context.Background(), nil, rs.SyncOpAttrs{})
	if err != nil {
		t.Fatalf("device list: %v", err)
	}
	if len(rv) != 1 || rv[0].Id.Resource != "a1" {
		t.Fatalf("device list: got %v resources, want one a1", rv)
	}
	if results.NextPageToken == "" {
		t.Error("device list first page: want non-empty token")
	}

	// First page must NOT carry an offset cursor (scroll paging, no offset).
	if fake.idsParams == nil || fake.idsParams.Offset != nil {
		t.Errorf("device list first page: offset = %v, want nil", fake.idsParams.Offset)
	}

	// Empty next cursor → empty token.
	ids = scrollOK([]string{aid}, "")
	fake = &fakeDeviceClient{ids: ids, details: details}
	d.client = fake
	_, results, err = d.List(context.Background(), nil, rs.SyncOpAttrs{})
	if err != nil {
		t.Fatalf("device list last page: %v", err)
	}
	if results.NextPageToken != "" {
		t.Errorf("device list last page: token = %q, want empty", results.NextPageToken)
	}

	// Meta.Pagination nil → empty token.
	okNil := hosts.NewQueryDevicesByFilterScrollOK()
	okNil.Payload = &models.DeviceapiDeviceResponse{Resources: []string{aid}}
	fake = &fakeDeviceClient{ids: okNil, details: details}
	d.client = fake
	_, results, err = d.List(context.Background(), nil, rs.SyncOpAttrs{})
	if err != nil {
		t.Fatalf("device list nil pagination: %v", err)
	}
	if results.NextPageToken != "" {
		t.Errorf("device list nil pagination: token = %q, want empty", results.NextPageToken)
	}

	// Upstream errors fail closed with wrapCrowdStrikeError.
	d.client = &fakeDeviceClient{idsErr: errors.New("boom")}
	if _, _, err := d.List(context.Background(), nil, rs.SyncOpAttrs{}); err == nil {
		t.Error("device list id error: want error, got nil")
	}
	d.client = &fakeDeviceClient{ids: ids, detailsErr: errors.New("boom")}
	if _, _, err := d.List(context.Background(), nil, rs.SyncOpAttrs{}); err == nil {
		t.Error("device list details error: want error, got nil")
	}

	// The details call takes exactly the phase-1 page's AIDs.
	if fake.detailsParams == nil || len(fake.detailsParams.Ids) != 1 || fake.detailsParams.Ids[0] != "a1" {
		t.Errorf("details Ids = %v, want [a1] (phase-1 page ids, unchunked)", fake.detailsParams.Ids)
	}
	if fake.idsCalls != 1 {
		t.Errorf("ids calls = %d, want 1 (the details-Ids fake only serves the first page)", fake.idsCalls)
	}

	// Resume from the first page's token → phase-1 cursor == "next1".
	ids = scrollOK([]string{aid}, "next1")
	fake = &fakeDeviceClient{ids: ids, details: details}
	d.client = fake
	_, results, err = d.List(context.Background(), nil, rs.SyncOpAttrs{})
	if err != nil {
		t.Fatalf("device list first page: %v", err)
	}
	if _, _, err = d.List(context.Background(), nil, rs.SyncOpAttrs{PageToken: pagination.Token{Token: results.NextPageToken}}); err != nil {
		t.Fatalf("device list resume: %v", err)
	}
	if fake.idsParams == nil || fake.idsParams.Offset == nil || *fake.idsParams.Offset != "next1" {
		t.Errorf("resume cursor = %v, want next1", fake.idsParams.Offset)
	}

	// Empty first-phase page → early return, no token, no detail call.
	emptyFake := &fakeDeviceClient{ids: scrollOK(nil, ""), details: details}
	d.client = emptyFake
	_, results, err = d.List(context.Background(), nil, rs.SyncOpAttrs{})
	if err != nil {
		t.Fatalf("device list empty page: %v", err)
	}
	if results.NextPageToken != "" {
		t.Errorf("device list empty page: token = %q, want empty", results.NextPageToken)
	}
	if emptyFake.detailsParams != nil {
		t.Error("device list empty page: want no detail call")
	}
	if emptyFake.idsCalls != 1 {
		t.Errorf("device list empty page: ids calls = %d, want 1", emptyFake.idsCalls)
	}
}
