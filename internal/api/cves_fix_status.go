// ABOUTME: Handler for GET /cves/{cve_id}/fix-status: fix status of a CVE per Linux distribution release.
// ABOUTME: Declares the response types the spec documents and converts fixstatus.Response to them.
package api

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/scarson/cvert-ops/internal/fixstatus"
	"github.com/scarson/cvert-ops/internal/store"
)

// GetCVEFixStatusInput defines path parameters for the fix-status endpoint.
type GetCVEFixStatusInput struct {
	CVEID string `path:"cve_id" doc:"CVE identifier (e.g. CVE-2024-12345)"`
}

// GetCVEFixStatusOutput is the response for GET /cves/{cve_id}/fix-status.
type GetCVEFixStatusOutput struct {
	Body *CVEFixStatus
}

// CVEFixStatus is the fix-status view of one CVE. The handler builds it from
// fixstatus.Response (fixStatusBody), whose fields it mirrors with their API
// documentation; TestFixStatusResponseTypesMatch keeps the two in step.
type CVEFixStatus struct {
	CVEID              string                `json:"cve_id"`
	CVEStatus          *string               `json:"cve_status" doc:"The CVE's status as its sources state it, such as PUBLISHED or REJECTED, in the case the feed sent; null when no source states one. A rejected or withdrawn CVE has no releases."`
	Published          *time.Time            `json:"published" doc:"When the CVE was published; null when no source gives a date. days_unfixed counts from it."`
	Releases           []CVEFixStatusRelease `json:"releases" doc:"One entry per distribution release with data about the CVE, ordered by distribution, then release. Empty for a CVE with no distribution data, and for a rejected or withdrawn CVE. A release that is not listed has no data; that is not a statement that it is unaffected."`
	SourcesUnavailable []string              `json:"sources_unavailable" enum:"osv,redhat" doc:"Sources some of whose stored data for this CVE could not be read. The rest of the answer is still given, without the entries of the data that could not be read. A Red Hat source record that cannot be read is listed here while the Red Hat entries are still given, since the record is not known to be withdrawn."`
}

// CVEFixStatusRelease is the fix status of one distribution release.
type CVEFixStatusRelease struct {
	Distribution   string                `json:"distribution" doc:"The distribution: the ecosystem before its first colon, such as Debian, Ubuntu or Red Hat."`
	Release        string                `json:"release" doc:"The release: the ecosystem after its first colon, such as 12, 22.04:LTS, Pro:FIPS-updates:22.04:LTS or enterprise_linux:9; empty when the ecosystem has none."`
	Ecosystem      string                `json:"ecosystem" doc:"The OSV ecosystem name of the release, such as Debian:12. Releases from the Red Hat Security Data API are named from the product CPE, as Red Hat:enterprise_linux:9. An entry without a Red Hat CPE takes the release of the one Red Hat CPE that other entries of the same Red Hat record give its product name; when there is no such CPE, or more than one, it is named from the product name as Red Hat sends it, as Red Hat:Red Hat Quay 3.12. They are separate from OSV's Red Hat releases, which name a repository stream, as Red Hat:enterprise_linux:9::appstream."`
	Status         string                `json:"status" enum:"affected_no_fix,under_investigation,fix_deferred,will_not_fix,out_of_support,fixed_version_unknown,fixed,not_affected" doc:"The worst of the packages' statuses, in this order from worst to best: affected_no_fix, under_investigation, fix_deferred, will_not_fix, out_of_support, fixed_version_unknown, fixed, not_affected."`
	ListsFixesOnly bool                  `json:"lists_fixes_only" doc:"This release's data lists only issued fixes, so a package it does not list is not shown to be unaffected. True for a release of a distribution whose OSV feed lists only fixes, such as Red Hat, AlmaLinux, Rocky Linux, Alpine or SUSE, when the release has no entry from the Red Hat Security Data API, which also lists unfixed and not affected packages."`
	Packages       []CVEFixStatusPackage `json:"packages" doc:"Package entries, ordered by package name ignoring case, then name, source, status and fixed version. Entries from different sources are never merged, even for one package name."`
	DaysUnfixed    *int                  `json:"days_unfixed" doc:"Whole days from the CVE's publication to now, for a release whose status is affected_no_fix, under_investigation or fix_deferred; null otherwise, or when the CVE has no published date."`
}

// CVEFixStatusPackage is one source's statement about one package of a release.
type CVEFixStatusPackage struct {
	Name          string     `json:"name" doc:"Package name as the source spells it."`
	PackageKind   string     `json:"package_kind" enum:"source,unknown" doc:"source: the entry names a source package. That is a Red Hat entry for an RPM, or an OSV entry of a distribution whose OSV records are known to name source packages. unknown: the kind is not known, as for a Red Hat container image or a Red Hat package string that is not an RPM, or an OSV entry of a distribution whose records are not known to name source or binary packages."`
	Source        string     `json:"source" enum:"osv,redhat" doc:"osv: OSV distribution advisories and per-CVE tracker records. redhat: the Red Hat Security Data API."`
	Status        string     `json:"status" enum:"fixed,fixed_version_unknown,affected_no_fix,not_affected,fix_deferred,will_not_fix,out_of_support,under_investigation" doc:"fixed: a fix has shipped; fixed_version gives its version. fixed_version_unknown: an OSV range with a last affected version and no fixed version, where the distribution states which versions are affected and not which version fixes it, or a range whose versions could not be read; this does not say whether a fix has shipped. affected_no_fix: affected with no fix, from an OSV range with an introduced version and neither a fixed nor a last affected version in a distribution whose feed lists unfixed issues (in a distribution whose feed lists only fixes such a range gives no entry), or from Red Hat's Affected state or a state Red Hat is not known to send. not_affected, fix_deferred, will_not_fix, out_of_support and under_investigation: Red Hat's package states."`
	FixedVersion  *string    `json:"fixed_version" doc:"The fixed version; null unless status is fixed. Red Hat package versions include the epoch, as 1:3.0.7-27.el9. A Red Hat container image fix gives the image digest or tag, as sha256:56bcc55b..., with the image repository as name. Null for a Red Hat fix whose package names no version."`
	FixedAt       *time.Time `json:"fixed_at" doc:"When the fix appeared; null unless status is fixed, and null when its date is unknown. fixed_at_source says where it comes from."`
	FixedAtSource *string    `json:"fixed_at_source" enum:"distribution_advisory,first_seen,unknown" doc:"Where fixed_at comes from; null unless status is fixed. distribution_advisory: the published date of the earliest distribution fix advisory (DSA, DLA, USN, RHSA, ALSA, RLSA, SUSE-SU, openSUSE-SU) carrying the fix, or Red Hat's release date. first_seen: when CVErt Ops first stored the fix. unknown: no date, including a fix stored before CVErt Ops began recording when fixes first appear."`
	AdvisoryIDs   []string   `json:"advisory_ids" doc:"IDs of the advisories that state this entry, sorted. Empty for a Red Hat package state, which names no advisory."`
}

// TransformSchema lists null among the enum values of CVEFixStatusPackage's
// nullable fields (enumsAllowNull).
func (CVEFixStatusPackage) TransformSchema(_ huma.Registry, s *huma.Schema) *huma.Schema {
	return enumsAllowNull(s)
}

func getCVEFixStatusHandler(s *store.Store) func(context.Context, *GetCVEFixStatusInput) (*GetCVEFixStatusOutput, error) {
	return func(ctx context.Context, input *GetCVEFixStatusInput) (*GetCVEFixStatusOutput, error) {
		if s == nil {
			return nil, huma.Error503ServiceUnavailable("database unavailable")
		}
		in, err := s.FixStatusInput(ctx, input.CVEID)
		if err != nil {
			return nil, fmt.Errorf("get fix status input: %w", err)
		}
		if in == nil {
			return nil, huma.Error404NotFound("CVE not found", nil)
		}
		resp := fixstatus.Assemble(*in, time.Now().UTC())
		logUnreadableFixStatusSources(ctx, resp)
		body := fixStatusBody(resp)
		return &GetCVEFixStatusOutput{Body: &body}, nil
	}
}

// logUnreadableFixStatusSources logs, at warn level, the sources of an answer
// whose stored data could not be read, with the CVE ID and the source_ids of the
// unreadable OSV and Red Hat cve_sources rows, so an operator can find the bad
// rows. The response names only the sources.
func logUnreadableFixStatusSources(ctx context.Context, resp fixstatus.Response) {
	if len(resp.SourcesUnavailable) == 0 {
		return
	}
	slog.WarnContext(ctx, "fix status: stored source data could not be read",
		"cve_id", resp.CVEID,
		"sources", resp.SourcesUnavailable,
		"unreadable_source_ids", resp.UnparsedSourceIDs)
}

// fixStatusBody converts the assembled fix-status view to its documented API
// type. Slices are never nil, so they serialise as [].
func fixStatusBody(r fixstatus.Response) CVEFixStatus {
	releases := make([]CVEFixStatusRelease, len(r.Releases))
	for i, rel := range r.Releases {
		pkgs := make([]CVEFixStatusPackage, len(rel.Packages))
		for j, p := range rel.Packages {
			pkgs[j] = CVEFixStatusPackage{
				Name:          p.Name,
				PackageKind:   string(p.PackageKind),
				Source:        string(p.Source),
				Status:        string(p.Status),
				FixedVersion:  p.FixedVersion,
				FixedAt:       p.FixedAt,
				FixedAtSource: (*string)(p.FixedAtSource),
				AdvisoryIDs:   nonNil(p.AdvisoryIDs),
			}
		}
		releases[i] = CVEFixStatusRelease{
			Distribution:   rel.Distribution,
			Release:        rel.Release,
			Ecosystem:      rel.Ecosystem,
			Status:         string(rel.Status),
			ListsFixesOnly: rel.ListsFixesOnly,
			Packages:       pkgs,
			DaysUnfixed:    rel.DaysUnfixed,
		}
	}
	return CVEFixStatus{
		CVEID:              r.CVEID,
		CVEStatus:          r.CVEStatus,
		Published:          r.Published,
		Releases:           releases,
		SourcesUnavailable: nonNil(r.SourcesUnavailable),
	}
}

// nonNil returns s, or an empty slice when s is nil, so it serialises as [].
func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
