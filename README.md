# ⚙️ openasn-pipeline — the compiler behind the OpenASN dataset

This repository builds the [OpenASN](https://github.com/openasn/openasn) data artifacts: it fetches the Tier A sources, runs the legal and quality gates, compiles the packed binary artifacts, validates them, and publishes to the data repo's nightly [`latest` release](https://github.com/openasn/openasn/releases/latest).

**Start at the [data repo](https://github.com/openasn/openasn)** — it owns the story: what OpenASN is, the source catalog and legal design, the artifact format ([FORMAT.md](https://github.com/openasn/openasn/blob/main/FORMAT.md)), the decision log, the curated overrides, and the releases users actually download. This repo is the machinery.

```
openasn/openasn            the dataset: overrides, licenses pins, spec, releases  ← users look here
openasn/openasn-pipeline   this repo: fetch → gates → compile → validate → publish
openasn/openasn-ruby       the Ruby client gem
```

## Layout & repo relationship

The pipeline reads curated inputs from a checkout of the data repo, resolved at run time:

1. `OPENASN_DATA_REPO=/path/to/openasn` (what CI sets), else
2. a sibling `../openasn` checkout (the local-dev convention).

From the data repo it consumes `data/overrides/`, `data/licenses/pins.json`, `spotchecks.yml`, `fetch-manifest.json`, `ATTRIBUTION.md`. Everything it produces lands in this repo's gitignored `build/` workspace, and releases upload to `openasn/openasn` (override with `OPENASN_PUBLISH_REPO` for forks/staging).

The **nightly build workflow lives in the data repo** (`.github/workflows/nightly-build.yml` there): running where the releases live means publishing works with that repo's own `GITHUB_TOKEN`, and once this pipeline repo is public the whole nightly needs zero secrets. This repo's CI runs the unit tests only.

## Stages

| stage | file | job |
|---|---|---|
| fetch | `pipeline/fetch.rb` | Tier A downloads: conditional GET, retries, keep-last-good; the IP→ASN backbone is derived here from RouteViews RIB dumps by `tools/rib2origin` (Go) |
| license gate | `pipeline/lib/license_gate.rb` | SHA-256 of every upstream license text vs pinned hashes; ANY drift fails the build |
| normalize | `pipeline/normalize.rb` | parse everything into canonical rows; overlap sanitizer; build the X4B vpn/dc overlays from X4B's hand-curated ASN lists and Manual.txt, expanded against our backbone; X4B's generated lists are not read (`lib/x4b_first_party.rb`, D-SRC-4) |
| crosscheck | `pipeline/crosscheck.rb` | ipverse category quality vs the X4B ∪ bad-asn reference set; drift alarms |
| compile | `pipeline/compile.rb` | flags, corrections, gap-fill via as-ip-blocks, pack OASN v1 + OORG v1 (CC0 names only: `org_names.txt` + Wikidata P3797); CSV `country` CC0 only (`asn_country.txt` + Wikidata P17/P159) |
| validate | `pipeline/validate.rb` | round-trip re-find, size sanity, ±20% deltas, the spot panel, orgs sentinels + org-count drift (G6) |
| verdict-move gate | `pipeline/lib/verdict_move_gate.rb` | G9: any network of ≥ `OPENASN_VERDICT_MOVE_MIN_ADDRESSES` IPv4 addresses (default 262,144) whose ASN-level verdict changed since the previous published `asn-categories.csv` with no override line touching it. `OPENASN_VERDICT_MOVE_GATE=warn` (default, never blocks) \| `fail` \| `off` |
| prepare | `pipeline/publish.rb` | convenience CSV, repo docs, and the source catalogue built ONCE for everything downstream |
| project + spool | `pipeline/export/project.rb`, `spool.rb` | sweep the native layers into coalesced effective intervals with a core-v1 verdict each |
| export writers | `pipeline/export/{csv,sqlite,mmdb}.rb` | `openasn.csv.gz`, `openasn.sqlite.gz`, `openasn.mmdb` from that one spool |
| validate exports | `pipeline/export/validate.rb` | re-read every export with an independent reader and compare it back to the spool |
| assemble | `pipeline/publish.rb`, `lib/release_assets.rb` | the explicit release inventory, manifest with provenance, SHA256SUMS |
| candidate gate | `pipeline/validate.rb` (G7) | the assembled candidate is complete, self-consistent, and still readable by an old native client |
| catalog gate | `pipeline/lib/catalog_gate.rb` (G10) | reads the completed CSV against both address tables, the name index, compiled fields and manifest counts before upload |
| publish | `pipeline/publish.rb` | ordered upload: payloads, then SHA256SUMS, then manifest LAST |

A build assembles in a fresh directory it owns (`build/work/candidate/<build_id>/`) and promotes it to `build/dist/` only once every gate has passed, so `build/dist` is the last GOOD build rather than a pile of every build. What ends up in a release is decided by the registry in `lib/release_assets.rb`, never by a directory listing: a file nothing registered is not uploaded, not checksummed and not mirrored, however loudly it sits in the same folder.

## Flags are evidence, not product labels

The compiler packs raw category, network-role, and OpenASN flag bits into the OASN artifacts. Client libraries turn those bits into the public verdict enum. Keep that boundary intact:

- `category=isp` is raw ASN metadata; clients usually expose it as `verdict=residential_isp` unless a stronger overlay wins.
- `bad_asn` means membership in `brianhama/bad-asn-list`, a curated hosting/cloud/colo ASN list. It is an infrastructure signal, not a claim of abuse.
- `x4b_dc`, `x4b_vpn`, cloud-provider overlays, and Tier B overlays may all be true for related ranges. The client precedence ladder decides which source wins and what appears in `Result#sources`.
- Provider attribution belongs to exact overlay hits. Do not widen exact provider IPs to nearby prefixes in the compiler unless the data repo has documented the false-positive tradeoff and exposed it as context-only.

## Running it

```bash
# next to a checkout of openasn/openasn:
ruby pipeline/run.rb             # full build into build/dist/ (~950MB downloads, ~5 min)
OFFLINE=1 ruby pipeline/run.rb   # rebuild from cache (fast dev iteration; gates that
                                 # need the network are skipped LOUDLY — never publish these)
PUBLISH=1 ruby pipeline/run.rb   # + upload to the openasn/openasn rolling release
OPENASN_EXPORTS=all ruby pipeline/run.rb   # which portable exports to build (see below)
rake test                        # unit tests (pure logic; no network, no data repo needed)
rake 'lookup[8.8.8.8]'           # classify an IP against your local build
rake 'diff[OLD,NEW,OUT]'         # which ranges changed core verdict or origin ASN between two builds
rake 'evidence:index[out.json]'  # ASN -> the sourced override lines behind its flags, category, name, country
rake overrides:candidates        # curation aid: writes candidate lists to build/work/
rake licenses:check              # verify upstream license pins without building
```

Requirements: Ruby ≥ 3.2, Go (version in `tools/rib2origin/go.mod`; stdlib only, compiled on first run), `jq` recommended (streams the ~69MB ipverse JSON; a stdlib fallback exists but is memory-hungry), `gh` CLI for publishing. The portable exports add two **build-only** toolchains — Python ≥ 3.9 for SQLite/CSV and Go for MMDB — described below.

### The IP→ASN backbone

Prefix → origin ASN is computed by this repo, not downloaded: `tools/rib2origin` reads one 2-hourly TABLE_DUMP_V2 RIB from each of ten RouteViews collectors (`Sources::ROUTEVIEWS_COLLECTORS`, ~850MB) and keeps an origin only when at least two distinct peer ASes see it (the rules are in the data repo's DECISIONS.md, D-SRC-2 (backbone)). Space that nobody announces stays `unknown`. `OPENASN_RV_RIB_SLOT=YYYYMMDD.HHMM` rebuilds a specific slot. The legacy sapics backbone is still selectable with `OPENASN_BACKBONE=sapics`, but its licence pin has been removed, so such a build fails the licence gate until it is deliberately re-pinned.

### Comparing two builds

`rake 'diff[OLD_DIR,NEW_DIR,OUT_DIR]'` (or `ruby pipeline/tools/build_diff.rb`)
reports every address range whose verdict or origin ASN differs between two
builds. Each directory holds one build's `openasn-ipv4.bin`,
`openasn-ipv6.bin` and `openasn-orgs.bin` (`manifest.json` optional), for
example a weekly pin and the rolling build:

```bash
gh release download v2026.10.18 -R openasn/openasn -D /tmp/old -p 'openasn-*.bin' -p manifest.json
gh release download latest      -R openasn/openasn -D /tmp/new -p 'openasn-*.bin' -p manifest.json
rake 'diff[/tmp/old,/tmp/new,/tmp/diff]'
```

It writes `changes.csv.gz` (one row per maximal changed range: old and new
ASN, verdict and the rule that produced it) and `summary.json` (changed
ranges and addresses per family, and the verdict transitions ranked by
addresses). Both builds go through the same projection as the portable
exports, so a verdict here is the `core_verdict` an SQLite/CSV/MMDB consumer
reads: Tier A only, never Tier B. The tool fetches and publishes nothing.
### Evidence index

`rake 'evidence:index[OUT.json]'` (or `ruby pipeline/tools/evidence_index.rb`)
writes, for every ASN that a `data/overrides/` line touches, the line itself:
file and line number, what it does to the build (`flag:vpn_provider`,
`category:isp`, `org_name`, ...), the client rule it can surface as
(`asn_vpn_provider`, `asn_category`, ...), every source URL on the line and
its date. It reads the data repo the same way the build does
(`OPENASN_DATA_REPO` or the sibling `../openasn`), validates it with the
build's own loader, and records the data repo commit plus a
`line_url_template` so each entry links to the exact line that was in force.

The artifacts carry the flag bits a line produces, not the line. This index
is the join back from (ASN, rule) to the evidence. It is operator tooling,
not a release asset: nothing in the nightly writes or uploads it. On data
repo `d6887bc1` it holds 3,015 ASNs and 5,350 entries (1.4 MB JSON, 177 KB
gzipped).

## Portable exports

The release carries the same data in three portable representations
alongside the packed artifacts: `openasn.sqlite.gz`, `openasn.csv.gz` and
`openasn.mmdb`. All three are projected from the SAME spool of coalesced
effective intervals, so they cannot disagree with each other, and each
carries the `core-v1` classification profile and lookup policy 1 stamped in
its own metadata. The public specification is
[EXPORT_FORMATS.md](https://github.com/openasn/openasn/blob/main/EXPORT_FORMATS.md)
in the data repo.

### Modes

`OPENASN_EXPORTS` selects what a run builds:

| mode | builds |
|---|---|
| `none` | nothing; the native artifacts only, exactly as before this feature existed |
| `portable` | `openasn.sqlite.gz` + `openasn.csv.gz` |
| `all` | those two plus `openasn.mmdb` |

**When the variable is unset, the mode comes from the DATA repo**, from
`export-contract.json`'s `required_mode`. That file is the promise to
consumers, and it lives over there rather than here for a reason: once a
release ships `openasn.sqlite.gz`, a later release that quietly omits it
breaks every pinned updater. A constant in this repo could be forgotten by a
scheduled run; a tracked file in the repo that publishes the data cannot,
and it is raised through the same reviewed PR that installs the toolchain
the new asset needs. A dataset checkout with no contract file at all
predates the feature and requires nothing; a malformed one is a hard
failure, never a silent fallback.

A local run may select any mode, above or below required, for debugging. A
**publishing** run may not select below required, and every asset the
selected mode declares must validate or nothing is uploaded.

### Build-only toolchains

Neither reaches a consumer: nothing we ship needs Python or Go, and the
native artifacts are byte-identical whether or not the exports were built.

| toolchain | needed for | resolved by |
|---|---|---|
| Python ≥ 3.9 with `sqlite3` | `portable`, `all` | `OPENASN_PYTHON`, else an ordered candidate list (`pipeline/export/sqlite.rb`) |
| Go (`go.mod` pins the version) | `all` only | `OPENASN_MMDB_TOOL`, else compiled from `tools/mmdbwriter/` |

**Which Python is not cosmetic.** `sqlite3.sqlite_version` decides the
physical bytes of the database, and a bare `python3` is whatever PATH
happens to resolve — on one development machine that is a Python 3.4 that is
killed on startup, and among healthy interpreters `/usr/bin/python3` and a
Homebrew one ship different SQLite libraries. So the interpreter is chosen
explicitly, probed before it is allowed anywhere near a release, and its
path, version and SQLite version are recorded in the export metadata's
`producer` block and in the manifest's `export_producer.tools`. Byte
reproducibility is scoped to that recorded producer environment; semantic
equivalence holds everywhere.

### Reproducing and inspecting an export

```bash
# One build, twice, into two directories: same inputs and same recorded
# toolchain produce the same payload hashes.
OPENASN_EXPORTS=all OFFLINE=1 ruby pipeline/run.rb
rake 'exports:from_release[build/dist,build/work/repro]'   # verifies; can never publish
sha256sum build/dist/openasn.csv.gz build/work/repro/openasn.csv.gz

# Re-validate an assembled candidate from files already on disk.
rake 'exports:validate[build/work/export/<generation>]'

# Size, time and (measured from outside) memory for the writers.
/usr/bin/time -l bundle exec rake 'exports:benchmark[build/dist,build/work/export-bench]'

rake exports:test        # export unit tests only, offline, synthetic fixtures
rake exports:mmdb_test   # + the Go writer: build, vet, Go tests, Ruby MMDB suite
```

`exports:from_release` re-exports an already published snapshot and is
deliberately incapable of publishing what it produces: it fetches nothing,
checks no license and runs no drift gate, so its output is stamped
`NOT-PUBLISHABLE.txt` and it refuses to run at all while `PUBLISH` is set.

### The MMDB writer (build-only Go toolchain)

`tools/mmdbwriter/` is a small Go module that turns the export spool into
`openasn.mmdb`. It is a **build** dependency: no consumer needs Go, existing
native clients are untouched, and the tool has no HTTP client and no file
discovery — every input arrives as an explicit path.

Pinned in `go.mod` / `go.sum` and exercised by CI:

| Dependency | Version | Role |
|---|---|---|
| Go toolchain | `1.24.0` | `go` directive in `go.mod` |
| `github.com/maxmind/mmdbwriter` | `v1.2.0` | writer |
| `github.com/oschwald/maxminddb-golang/v2` | `v2.1.1` | **independent** reader used by `verify` |
| `go4.org/netipx` | `v0.0.0-20231129151722-fdeea329fbba` | indirect (exact range → prefixes) |
| `golang.org/x/sys` | `v0.38.0` | indirect |

The reader is a different codebase from the writer on purpose: a writer
validating its own output with its own reader is one codebase agreeing with
itself, and the point of shipping MMDB is that a stranger's reader can open
the file.

```bash
go -C tools/mmdbwriter build -o ../../build/work/openasn-mmdb .

build/work/openasn-mmdb build  --records build/work/export/<gen>/records.jsonl \
                               --metadata build/work/export/<gen>/metadata.json \
                               --output  build/work/export/<gen>/openasn.mmdb
build/work/openasn-mmdb verify --database build/work/export/<gen>/openasn.mmdb \
                               --records build/work/export/<gen>/records.jsonl \
                               --metadata build/work/export/<gen>/metadata.json

rake exports:mmdb_test   # build + vet + Go unit tests + the Ruby MMDB suite
```

Both modes exit 0 only on full success and print a structured JSON summary on
stdout, with diagnostics on stderr. `verify` runs the independent reader's
structural check, validates the standard metadata, compares the decoded
payload at every interval start and end plus an interior, probes both sides of
every gap, and walks the whole tree to prove the stored prefixes tile the
spool's intervals exactly — which is what catches a widened CIDR or a phantom
alias that a lookup alone would never see.

Two hard gates live in `build` (see `EXPORT_FORMATS.md` §6.4). A combined MMDB
stores IPv4 inside `::/96`, so native IPv6 data overlapping `::/96` or the
mapped prefix `::ffff:0:0/96` would collide with it. Either one fails the
build loudly; the counts are logged on every run so a future violation is
visible before it fails a nightly (both are 0 on the 2026-09-18 snapshot).

## Enrichment tooling (operator-run, never part of the build)

`pipeline/enrich/` is an LLM-assisted **curation aid**: it drafts ASN
classification candidates that humans review and graduate through normal
data-repo PRs. The rule it exists to serve: **LLMs draft labels; OpenASN
publishes reviewed evidence.** Three invariants are load-bearing:

- **The nightly build never calls an LLM.** These tasks spend operator
  money/quota and are always invoked by hand; `rake build` and
  `pipeline/run.rb` do not touch this directory.
- **LLM output never writes to `data/overrides/`.** Everything lands under
  gitignored `build/` as review queues; only human-reviewed, source-commented
  lines reach the data repo, enforced by its lint.
- **Measure before trusting.** The pilot scores the classifier against a gold
  set built from OpenASN's own hand-curated labels before any candidate is
  taken seriously (per-label precision/recall, confidence calibration, and a
  full miss listing land in `build/work/enrich/pilot-*/report.md`).

```bash
rake enrich:pilot                 # score LLM classification vs our gold set
                                  #   ARM=local|enriched|both LIMIT=n BATCH=n FETCH=1
rake 'enrich:resume[pilot-<id>]'  # continue a killed run (per-batch checkpoints)
rake 'enrich:evidence[3352]'      # debug: the evidence packet for one ASN
rake 'enrich:classify[3352]'      # debug: one ASN end-to-end through the LLM
```

Backends (auto-detected, `OPENASN_ENRICH_BACKEND` to force): `claude` CLI (no
key needed), Anthropic API, or OpenAI API — both APIs with strict structured
outputs. Spend is capped per run (`OPENASN_ENRICH_MAX_CALLS`). External
evidence fetchers (RIPEstat, PeeringDB, RDAP, reverse DNS, website titles)
consult sources **per-record** with rate caps and an identifying User-Agent,
cache under `build/cache/enrich/`, and never republish fetched text — the
legal posture is documented at the top of `pipeline/enrich/fetchers.rb`.

## License

MIT (see LICENSE). The compiled data artifacts are CC0 — the open-data contract, gates, and full provenance story live in the [data repo](https://github.com/openasn/openasn).
