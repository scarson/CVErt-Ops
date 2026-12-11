-- ABOUTME: Creates cve_fix_first_seen, which records when CVErt Ops first saw each distribution fix of a CVE.
-- ABOUTME: Seeds a row with no date for every distribution fix already stored in cve_affected_packages.

-- The migration runner executes each statement of this file in its own autocommit,
-- so a failed deploy can leave some statements applied. Each statement is written
-- to be safe to run again.

-- One row per distribution fix of a CVE: a fixed version of a package in one
-- distribution release, such as Debian:12 or Red Hat:enterprise_linux:9::baseos.
-- The merge inserts a row the first time any source shows the fix and never
-- updates it, so first_seen_at is the first time CVErt Ops saw the fix. NULL means
-- the fix was already stored when tracking began, and its date is unknown.
--
-- package_name keeps the spelling of the first sighting. fix_key identifies the fix
-- with the package name folded as ecosystem.FoldedNameSQL folds it (the version
-- check index uses the same expression), so two spellings of one package share a
-- row. The ecosystem, package name and fixed version are unbounded feed text, and
-- a btree row holds at most 2,704 bytes, so the key is a SHA-256 digest. Each part
-- is digested first, so the parts have fixed lengths and no separator is needed.
-- The key is a stored column so that conflict targets name it rather than repeat
-- its expression. PostgreSQL 18 makes a generated column virtual by default, and a
-- virtual column cannot be indexed, hence STORED.
--
-- The foreign key is deferred because the late-binding CVE ID move updates child
-- tables before it updates cves. Rows go with their CVE.
CREATE TABLE IF NOT EXISTS cve_fix_first_seen (
    cve_id        text        NOT NULL REFERENCES cves(cve_id) ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED,
    ecosystem     text        NOT NULL,
    package_name  text        NOT NULL,
    fixed_version text        NOT NULL CHECK (fixed_version <> ''),
    first_seen_at timestamptz DEFAULT now(),
    fix_key       bytea       NOT NULL GENERATED ALWAYS AS (sha256(
        text_key_digest(ecosystem)
        || text_key_digest(CASE WHEN ecosystem = 'PyPI' THEN regexp_replace(lower(package_name), '[-_.]+', '-', 'g') ELSE lower(package_name) END)
        || text_key_digest(fixed_version))) STORED,
    PRIMARY KEY (cve_id, fix_key)
);

-- Global corpus table: no org_id and no RLS. UPDATE and DELETE are for the
-- late-binding CVE ID move, which moves rows to the surviving CVE ID.
GRANT SELECT, INSERT, UPDATE, DELETE ON cve_fix_first_seen TO cvert_ops_app;

-- Every distribution fix stored before tracking began gets a row with no date.
-- A distribution is an ecosystem whose base name, the part before the first
-- colon, is in the distros set of internal/ecosystem/ecosystem.go. The list below
-- must hold the same names, and TestFixFirstSeenSeedListsDistros checks that.
-- cve_affected_packages has no foreign key to cves, so the CVE's existence is
-- checked here. Ranges that differ only in their introduced version, or in the
-- package name's spelling, share a key and give one row. A GIT range's fixed value
-- is a source commit, not a shipped package version, so it is not a fix here.
INSERT INTO cve_fix_first_seen (cve_id, ecosystem, package_name, fixed_version, first_seen_at)
SELECT p.cve_id, p.ecosystem, p.package_name, p.fixed, NULL
FROM cve_affected_packages p
WHERE p.fixed IS NOT NULL AND p.fixed <> ''
  AND p.range_type IS DISTINCT FROM 'GIT'
  AND split_part(p.ecosystem, ':', 1) IN (
      'AlmaLinux', 'Alpaquita', 'Alpine', 'Azure Linux', 'BellSoft Hardened Containers',
      'Chainguard', 'Debian', 'Echo', 'Mageia', 'MinimOS', 'Red Hat', 'Red Hat Lightwell',
      'Rocky Linux', 'SUSE', 'TuxCare', 'Ubuntu', 'Wolfi', 'openEuler', 'openSUSE')
  AND EXISTS (SELECT 1 FROM cves c WHERE c.cve_id = p.cve_id)
ON CONFLICT (cve_id, fix_key) DO NOTHING;
