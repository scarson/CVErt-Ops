// ABOUTME: Compiles a validated alert DSL Rule into a CompiledRule with squirrel SQL predicates.
// ABOUTME: Regex conditions become PostFilters; watchlist IDs are appended as an EXISTS subquery.
package dsl

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	sq "github.com/Masterminds/squirrel"
	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/scarson/cvert-ops/internal/check"
	"github.com/scarson/cvert-ops/internal/ecosystem"
)

// Compile converts a validated Rule into a CompiledRule ready for the evaluator.
// watchlistIDs (if non-empty) are appended as an additional AND EXISTS pre-filter.
// The caller must call Validate before Compile.
func Compile(r Rule, ruleID uuid.UUID, dslVersion int, orgID uuid.UUID, watchlistIDs []uuid.UUID) (*CompiledRule, error) {
	// Validate refuses this at save; a stored rule past the limit fails closed here.
	if len(r.Conditions) > MaxConditions {
		return nil, fmt.Errorf("compile: %s", msgTooManyConditions)
	}
	if tooManyAndSets(r) {
		return nil, fmt.Errorf("compile: %s", msgTooManyAndSets)
	}
	if orMixesRegex(r) {
		return nil, fmt.Errorf("compile: %s", msgOrRegexMixed)
	}

	var predicates []predicate
	var postFilters []PostFilter
	hasEPSSCond := false
	allEPSS := true
	products := 0 // affected.cpe_product values, counted as Validate counts them

	// Under "or" every package eq and in condition shares one package branch.
	r, err := mergeOrPackageNames(r)
	if err != nil {
		return nil, fmt.Errorf("compile: %w", err)
	}
	corr, err := correlationFor(r)
	if err != nil {
		return nil, fmt.Errorf("compile: %w", err)
	}

	for _, c := range r.Conditions {
		spec, ok := fields[c.Field]
		if !ok {
			return nil, fmt.Errorf("compile: %s", fieldRefusal(c.Field))
		}
		// Validate refuses this at save; a stored rule with an operator its field
		// does not take fails closed here instead of compiling as another operator.
		if !containsStr(spec.validOps, c.Op) {
			return nil, fmt.Errorf("compile: condition %q: %s", c.Field, operatorRefusal(c))
		}

		if c.Field == "epss_score" {
			hasEPSSCond = true
		} else {
			allEPSS = false
		}

		if spec.kind == kindProduct {
			// Compile re-applies Validate's value checks and product limit, so a
			// stored rule that fails them fails closed (design section 5.2). A
			// product set is never correlated with package conditions (section 4.2).
			refs, err := compileProducts(c)
			if err != nil {
				return nil, fmt.Errorf("compile: condition %q %s: %w", c.Field, c.Op, err)
			}
			products += len(refs)
			predicates = append(predicates, predicate{branches: productSet(refs), products: refs})
			continue
		}

		if c.Op == "regex" {
			re, err := compileRegex(c.Value)
			if err != nil {
				return nil, fmt.Errorf("compile: regex compile: %w", err)
			}
			postFilters = append(postFilters, PostFilter{Field: c.Field, Negate: false, Pattern: re})
			continue
		}

		if spec.kind == kindAffected {
			// A CVE-ID set, correlated under "and" (design section 4.2); an
			// ecosystem condition folded into the rule's package sets adds nothing.
			p, ok, err := affectedPredicate(c, corr)
			if err != nil {
				return nil, fmt.Errorf("compile: condition %q %s: %w", c.Field, c.Op, err)
			}
			if ok {
				predicates = append(predicates, p)
			}
			continue
		}

		sqlizer, err := conditionToSQL(c, spec)
		if err != nil {
			return nil, fmt.Errorf("compile: condition %q %s: %w", c.Field, c.Op, err)
		}
		predicates = append(predicates, predicate{scalar: sqlizer})
	}
	if products > maxProducts {
		return nil, fmt.Errorf("compile: %s", msgTooManyProducts)
	}
	orProducts := orProductArrays(r.Logic, predicates)

	var watchlist func(candidateIDs []string) sq.Sqlizer
	if len(watchlistIDs) > 0 {
		watchlist = func(candidateIDs []string) sq.Sqlizer {
			return watchlistExpr(watchlistIDs, orgID, len(candidateIDs) > 0)
		}
	}
	if len(predicates) > 0 {
		// CompiledRule.Where combines the predicates by Logic.
		if r.Logic != LogicAnd && r.Logic != LogicOr {
			return nil, fmt.Errorf("compile: unknown logic %q", r.Logic)
		}
	} else if watchlist == nil {
		// All conditions are regex PostFilters.
		return nil, fmt.Errorf("compile: all conditions are regex with no watchlist IDs; add selective conditions")
	}

	var joins []string
	for _, c := range r.Conditions {
		if c.Field == "fts_query" {
			joins = append(joins, "cve_search_index si ON cves.cve_id = si.cve_id")
			break // only one FTS join needed
		}
	}

	isEPSSOnly := hasEPSSCond && allEPSS && len(r.Conditions) > 0
	return &CompiledRule{
		RuleID:       ruleID,
		DSLVersion:   dslVersion,
		predicates:   predicates,
		orProducts:   orProducts,
		watchlist:    watchlist,
		Joins:        joins,
		PostFilters:  postFilters,
		Logic:        r.Logic,
		IsEPSSOnly:   isEPSSOnly,
		HasEPSS:      hasEPSSCond,
		HasWatchlist: len(watchlistIDs) > 0,
		WatchlistIDs: watchlistIDs,
		OrgID:        orgID,
	}, nil
}

// orProductArrays returns, for an "or" rule with product conditions, the
// bound arrays of every product condition's values together, in rule order;
// otherwise nil. A CVE in any product set is in the set of all their values,
// because each value's names and other products keep their own group, so
// CompiledRule.Where matches every product condition of an "or" rule with
// candidate IDs through one CPE and one CNA branch.
func orProductArrays(logic Logic, predicates []predicate) *productArrays {
	if logic != LogicOr {
		return nil
	}
	var values []check.ProductRef
	for _, p := range predicates {
		values = append(values, p.products...)
	}
	if len(values) == 0 {
		return nil
	}
	a := newProductArrays(values)
	return &a
}

// compileProducts returns an affected.cpe_product condition's values, parsed,
// normalised and de-duplicated by productValues. It refuses what Validate
// refuses: an operator other than eq or in, a value the parser refuses, and an
// empty list.
func compileProducts(c Condition) ([]check.ProductRef, error) {
	if c.Op != "eq" && c.Op != "in" {
		return nil, errors.New(operatorRefusal(c))
	}
	refs, refused, err := productValues(c)
	if err != nil {
		return nil, err
	}
	if refused != nil {
		return nil, refused
	}
	return refs, nil
}

// watchlistExpr restricts results to CVEs that match at least one item without a version in
// the given watchlists, or name the package of one with a version (versionCandidateExpr).
func watchlistExpr(watchlistIDs []uuid.UUID, orgID uuid.UUID, hasCandidates bool) sq.Sqlizer {
	plain := plainWatchlistExpr(watchlistIDs, orgID, hasCandidates)
	versioned := versionCandidateExpr(watchlistIDs, orgID, hasCandidates)
	return sq.Expr(`(`+plain.sql+` OR `+versioned.sql+`)`, slices.Concat(plain.args, versioned.args)...)
}

// plainWatchlistExpr builds the EXISTS subquery that restricts results to CVEs matching at least
// one item without a version in the given watchlists. orgID is embedded explicitly because worker transactions
// use bypass_rls and do not rely on app.org_id being set.
//
// Each item type has its own EXISTS so the planner can use that type's partial index. A
// watchlist can hold thousands of CVE items, and one EXISTS with an OR across the types
// would scan all of them for every candidate CVE.
//
// The package and CPE branches are each skipped, by a test made once per statement, for
// lists with no item of their type. PostgreSQL runs a branch's EXISTS either as a lookup per
// CVE or as the set of every CVE that matches, built from the whole package or CPE table.
// hasCandidates says that the caller limits the statement to candidate CVEs: OFFSET 0 then
// keeps it to the lookup, because the planner can pick the set even for a few thousand
// candidates. Without candidates the choice is its own, and watchlistsPackageNameSQL and
// watchlistsCPEStartSQL first rule out the packages with no item's name and the CPEs that
// start as no item does.
//
// A package item's ecosystem matches a stored ecosystem that equals it or starts with it
// followed by a colon, so "Debian" covers every Debian release. It also matches a CVE whose CNA
// names the package by its package URL (cve_cna_affected.package_key), which is all there is
// until a feed of packages lists the CVE.
func plainWatchlistExpr(watchlistIDs []uuid.UUID, orgID uuid.UUID, hasCandidates bool) sqlPart {
	ids := pq.Array(watchlistIDs)
	args := []any{ids, orgID, ids, orgID, ids, orgID, ids, orgID, ids, orgID, ids, orgID, ids, orgID}
	packageMatch := watchlistsPackageMatchSQL("cap")
	keyMatch := `cves.cve_id IN (` + packageKeyCVEsSQL("cve_id", plainPackageItemsSQL()) + `)`
	cpeMatch := watchlistsCPEMatchSQL("cac")
	if hasCandidates {
		packageMatch += `
        OFFSET 0`
		keyMatch = `EXISTS (
        SELECT 1 FROM cve_cna_affected cna
        WHERE cna.cve_id = cves.cve_id
          AND ` + packageKeyMatchSQL("cna", plainPackageItemsSQL()) + `
        OFFSET 0
    )`
		cpeMatch += `
        OFFSET 0`
	} else {
		packageMatch = watchlistsPackageNameSQL("cap") + `
          AND ` + packageMatch
		cpeMatch = watchlistsCPEStartSQL("cac") + `
          AND ` + cpeMatch
		args = append(args, ids, orgID, ids, orgID, ids, orgID, ids, orgID)
	}
	return sqlPart{sql: `(
    EXISTS (
        SELECT 1 FROM watchlist_items wi
        WHERE wi.watchlist_id = ANY(?)
          AND wi.org_id       = ?
          AND wi.item_type    = 'cve'
          AND wi.deleted_at IS NULL
          AND wi.cve_id       = cves.cve_id
    )
    OR (EXISTS (SELECT 1 ` + plainPackageItemsSQL() + `) AND (EXISTS (
        SELECT 1 FROM cve_affected_packages cap
        CROSS JOIN LATERAL ` + coveringEcosystemsSQL("cap") + `
        WHERE cap.cve_id = cves.cve_id
          AND ` + packageMatch + `
    ) OR ` + keyMatch + `))
    OR (EXISTS (SELECT 1 ` + liveItemsSQL("cpe") + `) AND EXISTS (
        SELECT 1 FROM cve_affected_cpes cac
        WHERE cac.cve_id = cves.cve_id
          AND ` + cpeMatch + `
    ))
)`, args: args}
}

// WatchlistPackageMatchSQL is the condition under which the cve_affected_packages row
// aliased pkg matches the package watchlist item aliased item: the stored ecosystem equals
// the item's or starts with it followed by a colon, and the names are equal once folded
// by the stored ecosystem's rule. The alert-event listing uses it to name an event's
// matching items. Rules look a package up among all items with watchlistsPackageMatchSQL,
// which selects by the same comparison, so an event's listed matches are the items that
// make the rule fire. WatchlistPackageKeyMatchSQL is the other way in which an item matches.
func WatchlistPackageMatchSQL(pkg, item string) string {
	return `(lower(` + pkg + `.ecosystem) = lower(` + item + `.ecosystem)
              OR starts_with(lower(` + pkg + `.ecosystem), lower(` + item + `.ecosystem) || ':'))
         AND ` + ecosystem.FoldedNameSQL(pkg+".ecosystem", pkg+".package_name") +
		` = ` + ecosystem.FoldedNameSQL(pkg+".ecosystem", item+".package_name")
}

// WatchlistPackageKeyMatchSQL is the condition under which the cve_cna_affected row aliased cna
// names, by its package URL, the package of the package watchlist item aliased item.
func WatchlistPackageKeyMatchSQL(cna, item string) string {
	return cna + `.package_key = ` + ecosystem.PackageKeyForSQL(item+".ecosystem", item+".package_name")
}

// coveringEcosystemsSQL is a relation to join with the cve_affected_packages row aliased pkg:
// a row for each ecosystem that an item can name to cover the stored one, which are the
// stored one itself and its starts up to each colon, such as "debian" and "debian:12" for
// Debian:12. It holds a row more, the first, which watchlistsPackageMatchSQL leaves out: with
// a colon put before the ecosystem, even an empty one has a part to count.
//
// splitEcosystemSQL bounds how many rows that is.
//
// It counts with unnest, of which the planner expects 10 rows. It expects 1,000 of
// generate_series.
func coveringEcosystemsSQL(pkg string) string {
	return `unnest(` + splitEcosystemSQL(pkg+".ecosystem") + `) WITH ORDINALITY AS covering(part, position)`
}

// splitEcosystemSQL splits a stored ecosystem, in lower case and with a colon put before it,
// at its colons. It reads the first 256 characters: an item's ecosystem holds at most 64
// (watchlist_items.ecosystem), so what is cut off could only make a start that no item has.
// The merge bounds an ecosystem's length and the column does not, so a row stored before that
// bound can hold a longer one until its CVE is next merged. Trying each start of one with
// thousands of colons would take seconds for each rule.
func splitEcosystemSQL(stored string) string {
	return `string_to_array(':' || left(lower(` + stored + `), 256), ':')`
}

// watchlistsPackageMatchSQL is the condition under which the cve_affected_packages row
// aliased pkg, joined with its coveringEcosystemsSQL, matches at least one live package item
// without a version of a set of watchlists by WatchlistPackageMatchSQL's comparison. Its placeholders are
// liveItemsSQL's.
//
// Each covering ecosystem is looked up, with the package's name, in a hash table of the
// items, so the work grows with the number of colons and not with the number of items or of
// their ecosystems. The items are read once per statement.
//
// Two parts of the form are there for the planner (implementation-pitfalls.md DB-30). The
// covering ecosystems are joined, not tested in an EXISTS for the package: the planner would
// add the cost of the hash table for every package, and beside a cost that high it takes
// comparing every changed CVE with every match for as good as a hash join. IS TRUE keeps the
// lookup out of the joins, as a comparison with 1 would, but lets the planner expect half of
// the rows to pass. With one in 200, after watchlistsPackageNameSQL's one in 200, it would
// expect about one match and compare every changed CVE with each.
func watchlistsPackageMatchSQL(pkg string) string {
	eco := pkg + ".ecosystem"
	return `covering.position > 1
          AND ((array_to_string((` + splitEcosystemSQL(eco) + `)[2:covering.position], ':'), ` +
		ecosystem.CollapsesSeparatorsSQL(eco) + `, ` + ecosystem.FoldedNameSQL(eco, pkg+".package_name") + `) IN (
              ` + foldedPackageItemsSQL("item.ecosystem, item.separators_collapsed, ") + `
          )) IS TRUE`
}

// watchlistsPackageNameSQL is a condition that every cve_affected_packages row matched by
// watchlistsPackageMatchSQL satisfies: the row, aliased pkg, has the name of some live
// package item without a version of the set of watchlists, folded alike. Its placeholders are liveItemsSQL's.
//
// Over the whole corpus it leaves few packages whose ecosystem has to be taken apart.
func watchlistsPackageNameSQL(pkg string) string {
	return `(` + ecosystem.FoldedNameSQL(pkg+".ecosystem", pkg+".package_name") + ` IN (
              ` + foldedPackageItemsSQL("") + `
          ))::int = 1`
}

// foldedPackageItemsSQL selects the names of the live package items without a version of a set of watchlists,
// folded as ecosystem.FoldedNameSQL folds the name of a stored package, after columns: other
// columns of item, each followed by a comma. item.ecosystem is the item's ecosystem in lower
// case. item.separators_collapsed says by which of the two rules the name is folded, which the
// stored ecosystem decides (ecosystem.CollapsesSeparatorsSQL). Only an item of PyPI can cover
// a package whose separators are collapsed, so only such an item gives a row for each rule.
// Its placeholders are liveItemsSQL's.
//
// The rows for the rules come from unnest in the select list, because a join with them adds
// about 0.1 ms of planning to every evaluation of a rule. The planner expects 10 rows of it
// for each item. The test for a name, which every package item has, makes it expect one item
// in 200: PostgreSQL hashes the rows only when it expects them to fit in memory, and reads
// them all for every package otherwise.
func foldedPackageItemsSQL(columns string) string {
	return `SELECT ` + columns + `CASE WHEN item.separators_collapsed THEN ` + ecosystem.FoldedValueSQL("PyPI", "item.package_name") +
		` ELSE ` + ecosystem.FoldedValueSQL("", "item.package_name") + ` END
                  FROM (
                      SELECT lower(wi.ecosystem) AS ecosystem, wi.package_name,
                             unnest(CASE WHEN lower(wi.ecosystem) = lower('PyPI') THEN '{true,false}'::boolean[] ELSE '{false}'::boolean[] END) AS separators_collapsed
                      ` + plainPackageItemsSQL() + `
                        AND (wi.package_name IS NOT NULL)::int = 1
                  ) item`
}

// WatchlistCPEPrefixSQL is the CPE prefix that the CPE watchlist item aliased item stands
// for: its CPE in lower case, as feeds' CPEs are stored. An item can hold upper-case letters,
// because the column does not refuse them. CPE names are ASCII, which the C collation folds
// alike in every database locale.
func WatchlistCPEPrefixSQL(item string) string {
	return `lower(` + item + `.cpe_normalized COLLATE "C")`
}

// watchlistCPEStartSQL is what a CPE watchlist item is compared with: the first length
// characters of the CPE of the cve_affected_cpes row aliased cpe. The row matches the item
// when these, for the length of the item's WatchlistCPEPrefixSQL, equal that prefix. A CPE
// is compared as text, every character standing for itself: CPE names hold backslashes and
// underscores, which LIKE would read as an escape and a wildcard.
func watchlistCPEStartSQL(cpe, length string) string {
	return `left(` + cpe + `.cpe_normalized, ` + length + `)`
}

// WatchlistCPEMatchSQL is the condition under which the cve_affected_cpes row aliased
// cpe matches a CPE watchlist item, where prefix is the item's WatchlistCPEPrefixSQL: the
// stored CPE starts with it.
func WatchlistCPEMatchSQL(cpe, prefix string) string {
	return watchlistCPEStartSQL(cpe, `length(`+prefix+`)`) + ` = ` + prefix
}

// liveItemsSQL reads the live items of a type, aliased wi, of a set of watchlists. itemType
// is a watchlist_item_type value written in this package. The placeholders are the watchlist
// IDs and the org ID.
func liveItemsSQL(itemType string) string {
	return `FROM watchlist_items wi
                  WHERE wi.watchlist_id = ANY(?)
                    AND wi.org_id       = ?
                    AND wi.item_type    = '` + itemType + `'
                    AND wi.deleted_at IS NULL`
}

// plainPackageItemsSQL reads the live package items without a version, aliased wi, of a set of
// watchlists. Its placeholders are liveItemsSQL's.
func plainPackageItemsSQL() string {
	return liveItemsSQL("package") + `
                    AND wi.version IS NULL`
}

// watchlistsCPEMatchSQL is the condition under which the cve_affected_cpes row aliased cpe
// matches, by WatchlistCPEMatchSQL's comparison, at least one live CPE item of a set of
// watchlists. Its placeholders are liveItemsSQL's, twice.
//
// The items' lengths and prefixes are each read once per statement. A CPE is cut to each
// length and looked up among the prefixes in a hash table, so the work grows with the
// number of different lengths and not with the number of items. Lengths above the CPE's
// size in bytes are left out: that size is at least its length and, unlike the length, is
// read without scanning the text.
//
// The planner expects half of the CPEs to pass a bare IN, and about one in 200 to pass a
// number that equals 1. With the first estimate it does not expect the set of matching
// CVEs of a large corpus to fit in memory, and looks every CVE up instead
// (implementation-pitfalls.md DB-30).
func watchlistsCPEMatchSQL(cpe string) string {
	prefix := WatchlistCPEPrefixSQL("wi")
	return `EXISTS (
              SELECT 1 FROM unnest(ARRAY(
                  SELECT DISTINCT length(` + prefix + `) ` + liveItemsSQL("cpe") + `
              )) AS item(len)
              WHERE item.len <= octet_length(` + cpe + `.cpe_normalized)
                AND (` + watchlistCPEStartSQL(cpe, "item.len") + ` IN (
                  SELECT ` + prefix + ` ` + liveItemsSQL("cpe") + `
                ))::int = 1
          )`
}

// watchlistsCPEStartSQL is a condition that every cve_affected_cpes row matched by
// watchlistsCPEMatchSQL satisfies: the row, aliased cpe, starts with the same characters as
// some live CPE item of the set of watchlists, compared up to the shortest item's length. Its
// placeholders are liveItemsSQL's, three times.
//
// Over the whole corpus it leaves few CPEs to be cut to every length: the product names of a
// real list have tens of different lengths. A list with an item as short as "cpe:2.3:a:" gains
// nothing from it.
func watchlistsCPEStartSQL(cpe string) string {
	prefix := WatchlistCPEPrefixSQL("wi")
	shortest := `(SELECT min(length(` + prefix + `)) ` + liveItemsSQL("cpe") + `)`
	return `(` + watchlistCPEStartSQL(cpe, shortest) + ` IN (
              SELECT left(` + prefix + `, ` + shortest + `) ` + liveItemsSQL("cpe") + `
          ))::int = 1`
}

// conditionToSQL converts a single validated Condition to a squirrel Sqlizer.
func conditionToSQL(c Condition, spec fieldSpec) (sq.Sqlizer, error) {
	switch spec.kind {
	case kindFloat:
		return numericSQL(spec.sqlExpr, c.Op, c.Value, func(raw json.RawMessage) (interface{}, error) {
			var v float64
			if err := decodeScalar(raw, &v); err != nil {
				return nil, err
			}
			return v, nil
		})
	case kindTime:
		return numericSQL(spec.sqlExpr, c.Op, c.Value, func(raw json.RawMessage) (interface{}, error) {
			var s string
			if err := decodeScalar(raw, &s); err != nil {
				return nil, err
			}
			return time.Parse(time.RFC3339, s)
		})
	case kindBool:
		var v bool
		if err := decodeScalar(c.Value, &v); err != nil {
			return nil, fmt.Errorf("bool value: %w", err)
		}
		return sq.Eq{spec.sqlExpr: v}, nil
	case kindString, kindEnum:
		canon := func(v string) string { return v }
		if c.Field == "cve_id" {
			canon = canonicalCVEID
		}
		return setSQL(spec.sqlExpr, c, canon)
	case kindStrArray:
		vals, err := conditionValues(c)
		if err != nil {
			return nil, err
		}
		switch c.Op {
		case "contains_any":
			return sq.Expr(spec.sqlExpr+" && ?", pq.Array(vals)), nil
		case "contains_all":
			return sq.Expr(spec.sqlExpr+" @> ?", pq.Array(vals)), nil
		default:
			return nil, fmt.Errorf("unsupported op %q for strArray", c.Op)
		}
	case kindText:
		return textSQL(spec.sqlExpr, c.Op, c.Value)
	case kindFTS:
		var s string
		if err := decodeScalar(c.Value, &s); err != nil {
			return nil, fmt.Errorf("condition %q: value must be a string", c.Field)
		}
		return sq.Expr("si.fts_document @@ websearch_to_tsquery('english', ?)", s), nil
	default:
		return nil, fmt.Errorf("unsupported field kind %d", spec.kind)
	}
}

func numericSQL(sqlExpr, op string, raw json.RawMessage, parse func(json.RawMessage) (interface{}, error)) (sq.Sqlizer, error) {
	v, err := parse(raw)
	if err != nil {
		return nil, fmt.Errorf("numeric value: %w", err)
	}
	switch op {
	case "gt":
		return sq.Gt{sqlExpr: v}, nil
	case "gte":
		return sq.GtOrEq{sqlExpr: v}, nil
	case "lt":
		return sq.Lt{sqlExpr: v}, nil
	case "lte":
		return sq.LtOrEq{sqlExpr: v}, nil
	case "eq":
		return sq.Eq{sqlExpr: v}, nil
	case "neq":
		return sq.NotEq{sqlExpr: v}, nil
	default:
		return nil, fmt.Errorf("unsupported numeric op %q", op)
	}
}

// cveIDPattern matches a CVE ID in any case. Stored CVE IDs are upper case;
// other stored identifiers, such as GHSA IDs, are mixed case.
var cveIDPattern = regexp.MustCompile(`(?i)^cve-\d{4}-\d+$`)

// canonicalCVEID returns v in upper case when it is a CVE ID, so a rule that
// writes "cve-2024-1234" matches the stored "CVE-2024-1234". Any other value is
// returned as written.
func canonicalCVEID(v string) string {
	if cveIDPattern.MatchString(v) {
		return strings.ToUpper(v)
	}
	return v
}

// setSQL builds eq/neq as one bound value and in/not_in as one bound array
// (pitfall DB-12: one placeholder per list value can pass PostgreSQL's 65,535
// parameter limit), each value passed through canon first. sqlExpr is a field
// registry constant, never user input.
func setSQL(sqlExpr string, c Condition, canon func(string) string) (sq.Sqlizer, error) {
	vals, err := conditionValues(c)
	if err != nil {
		return nil, err
	}
	for i, v := range vals {
		vals[i] = canon(v)
	}
	switch c.Op {
	case "in":
		return sq.Expr(sqlExpr+" = ANY(?)", pq.Array(vals)), nil
	case "not_in":
		return sq.Expr(sqlExpr+" <> ALL(?)", pq.Array(vals)), nil
	case "eq":
		return sq.Eq{sqlExpr: vals[0]}, nil
	default:
		return sq.NotEq{sqlExpr: vals[0]}, nil
	}
}

// escapeLike escapes ILIKE metacharacters (%, _, \) so they are treated as
// literal characters in PostgreSQL ILIKE patterns.
func escapeLike(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `%`, `\%`)
	s = strings.ReplaceAll(s, `_`, `\_`)
	return s
}

func textSQL(sqlExpr, op string, raw json.RawMessage) (sq.Sqlizer, error) {
	var v string
	if err := decodeScalar(raw, &v); err != nil {
		return nil, fmt.Errorf("text value: %w", err)
	}
	escaped := escapeLike(strings.ToLower(v))
	switch op {
	case "contains":
		return sq.ILike{sqlExpr: "%" + escaped + "%"}, nil
	case "starts_with":
		return sq.ILike{sqlExpr: escaped + "%"}, nil
	case "ends_with":
		return sq.ILike{sqlExpr: "%" + escaped}, nil
	default:
		return nil, fmt.Errorf("unsupported text op %q", op)
	}
}
