package connector

import (
	"fmt"
	"net/mail"
	"strconv"

	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/annotations"
	"github.com/conductorone/baton-sdk/pkg/pagination"
)

var ResourcesPageSize int64 = 50

// resourceExternalID attaches the external id to a resource. Resource.ExternalId
// is marked deprecated in c1/connector/v2/resource.proto ("no longer used") with
// no replacement in the vendored baton-sdk, so all access is centralized in
// resourceExternalID / resourceExternalIDOf.
func resourceExternalID(r *v2.Resource, id string) *v2.Resource {
	r.ExternalId = &v2.ExternalId{Id: id} //nolint:staticcheck // no non-deprecated replacement in vendored baton-sdk
	return r
}

func resourceExternalIDOf(r *v2.Resource) string {
	if r == nil {
		return ""
	}
	ext := r.ExternalId //nolint:staticcheck // no non-deprecated replacement in vendored baton-sdk
	if ext == nil {
		return ""
	}
	return ext.Id
}

func validateEmail(email string) bool {
	_, err := mail.ParseAddress(email)

	return err == nil
}

func handleNextPage(bag *pagination.Bag, page int64) (string, error) {
	nextPage := fmt.Sprintf("%d", page)
	pageToken, err := bag.NextToken(nextPage)
	if err != nil {
		return "", fmt.Errorf("failed to generate next page token: %w", err)
	}

	return pageToken, nil
}

func parsePageToken(i string, resourceID *v2.ResourceId) (*pagination.Bag, int64, error) {
	b := &pagination.Bag{}
	err := b.Unmarshal(i)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to unmarshal page token: %w", err)
	}

	if b.Current() == nil {
		b.Push(pagination.PageState{
			ResourceTypeID: resourceID.ResourceType,
			ResourceID:     resourceID.Resource,
		})
	}

	page, err := convertPageToken(b.PageToken())
	if err != nil {
		return nil, 0, fmt.Errorf("failed to convert page token to integer: %w", err)
	}

	return b, page, nil
}

// convertPageToken converts a string token into an int.
func convertPageToken(token string) (int64, error) {
	if token == "" {
		return 0, nil
	}

	page, err := strconv.ParseInt(token, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("failed to parse page token as integer: %w", err)
	}

	return page, nil
}

type RateLimitInfo struct {
	Limit     int64
	Remaining int64
}

func NewRateLimitInfo(limit, remaining int64) RateLimitInfo {
	return RateLimitInfo{
		Limit:     limit,
		Remaining: remaining,
	}
}

func WithRateLimitAnnotations(rateLimitInfo ...RateLimitInfo) annotations.Annotations {
	annos := annotations.Annotations{}

	for _, info := range rateLimitInfo {
		annos.Append(
			&v2.RateLimitDescription{
				Limit:     info.Limit,
				Remaining: info.Remaining,
				ResetAt:   nil,
			},
		)
	}

	return annos
}
