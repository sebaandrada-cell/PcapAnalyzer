---
name: publishing-a-release
description: Use when the owner asks to publish, release, ship or upload a new PcapAnalyzer version (GitHub Releases, Gumroad, landing, public demo site), bump the version, or asks "qué falta para sacar la X.Y.Z". Also when a merge to main changes anything a user downloads.
---

# Publishing a PcapAnalyzer release

## Overview

A release keeps these in sync: two download files with the same content
(`.tar.gz` and `.zip`) in GitHub Releases and Gumroad, the texts that describe
them, the landing and demo (Vercel, deployed from `main`), and the record of
what was published. The product is free (0 €) and open source (Apache 2.0).
Nothing public changes without the owner's explicit OK for that action.

```
version PR ──merge──▶ main ──▶ build on the Mac ──▶ GitHub Release ──▶ Gumroad
                       │                                                  │
                       └─▶ demo site (Vercel)      landing PR ◀───────────┘
                                                       └─▶ record PR
```

## Hard facts that are not in the code

- **Where things run.** Version, landing and record PRs come from a cloud
  session on its `claude/...` branch. The build, `gh release create`,
  `gh repo edit` and the Gumroad upload run on the owner's Mac: from the cloud
  GitHub answers 403 to creating releases and changing repository settings, and
  pushes to `release/*` are refused.
- **Mac repository:** `/Users/sebas/Code/PcapAnalyzer`. The old clone in
  `/Users/sebas/Documents/Claude/wireapp` is in iCloud and `git pull` fails there.
- **Approval.** Merging a PR, publishing on GitHub and changing Gumroad are
  separate steps. The Mac session wants the owner's own written message naming
  the version and the steps, copied by the server: ask for that sentence at the
  start and pass its message id in the same turn. The project memory
  (`releases.md`) says what has worked.
- **A merge into `main` is a deploy** of the public demo and the landing. Say so
  when asking for the merge.
- **The GitHub release is announced by installed apps** (`app/updates.py`, from
  1.13.0): they read the `latest` release and its `vX.Y.Z` tag. Pass both files
  to the same `gh release create`, never publish first and upload later, and
  never mark a test release as latest.
- **sha256.** `git archive` gives the same content for the same commit, but the
  `.tar.gz` bytes depend on the platform's gzip, so Linux and CI builds have
  another sha256. The Mac build is the one that counts. Files marked
  `export-ignore` in `.gitattributes` do not change the content.
- Tags exist only as GitHub Releases. There is no CHANGELOG; do not invent one.
- Never message downloaders ("Skip for now" when Gumroad offers it) and never
  post anywhere: the owner publishes the posts.
- Vercel answers 429 to `curl`: check the demo and the landing in a browser.

## Procedure

Every step has an expected result; stop when it does not match. Replace X.Y.Z.

### A. Version PR (cloud)

1. **Preconditions.** Check that nobody has started: open PRs, `releases.md` in
   the project memory and the project files for X.Y.Z. If it is prepared, continue
   from there and do not redo its materials. Clean tree on top of the latest `origin/main`; no other
   open PR that should go in this version. Each PR of this procedure starts from
   the latest `origin/main`. For the Python commands, a virtualenv in
   `backend/.venv` with `requirements-dev.txt`, and tshark.
2. **Version.** Same string in `backend/app/__init__.py` (`__version__`) and
   `frontend/package.json` (`version`). `package-lock.json` stays at 0.0.0.
3. **Numbers.** Take them from the code, never from an old text:
   ```bash
   cd backend && .venv/bin/python -c "import app.analysis; from app.detectors import DETECTORS; print(len(DETECTORS), 'detectors')"
   ```
   ```bash
   grep -c 'ok "' scripts/verify-bundle.sh
   ```
   (`import app.analysis` first: importing `app.detectors` alone fails with a
   circular import.)
   The second is the number of checks (it must match `RESULTADO: N correctos` in
   the CI log). The sample's number of problems is the length of
   `analysis.issues` in `frontend/public/demo/demo.json`.
4. **Texts in this PR:** `README.md`, `README.es.md` (also the module count in
   the tree), `README.tr.md` and `QUICKSTART.md` if they changed. Find every
   mention of the old number with `git grep -nw <old number>`. Texts that go out
   later (landing, Gumroad, repository description) are prepared now and applied
   in B and C.
5. **Demo data**, always, because the demo shows the version:
   ```bash
   backend/.venv/bin/python scripts/make-demo-data.py
   ```
   Run it from the repository root. It needs tshark and sets demo mode itself. If the sample capture changed, run
   the tests first and copy `backend/tests/fixtures/sample.pcap` over
   `frontend/public/sample.pcap`.
6. **New backend route used by the UI?** It must be in three places or the
   Docker bundle answers 405 or the web page instead of the API: the proxy
   regex in `frontend/nginx.conf`, the proxy in `frontend/vite.config.ts`, and a
   check in `scripts/verify-bundle.sh`.
7. **Pictures** if the number of detectors or the look changed:
   `marketing/gumroad/portada-*.png`, `marketing/06-detected-problems-en.jpg`
   and the versions in `marketing/README.md`, which explains how to take the
   screenshots. Keep the layout of the previous covers.
8. **Materials** in the project files, copied from the previous version:
   `release/notas-X.Y.Z.md` (Spanish, with what is untested or provisional),
   `release/comandos-X.Y.Z.sh`, `release/landing-X.Y.Z.patch`,
   `gumroad/descripcion-X.Y.Z.md`, `gumroad/portadas-X.Y.Z/`.
9. **CI.** `Release bundle check` does not run on pull requests. Start it on the
   branch and wait for green, together with the PR checks:
   ```bash
   gh api -X POST repos/sebaandrada-cell/PcapAnalyzer/actions/workflows/release-check.yml/dispatches -f ref=<branch>
   ```
10. Merge with the owner's OK. `Release bundle check` must be green on the merge
    commit: that commit is the one to build. Write down its full SHA.

### B. Publish (Mac, needs the owner's OK)

`release/comandos-X.Y.Z.sh` does steps 11 and 12 in one go (build, sha256 in the
notes, release, back to `main`). Use the script or the steps, never both, and in
both cases check the download at the end of step 12. The script builds
`origin/main`: if something else was merged after step 10, use the steps.

11. **Build** from the merge commit:
    ```bash
    cd /Users/sebas/Code/PcapAnalyzer && git fetch origin main && git checkout --detach <merge commit SHA> && scripts/build-release.sh X.Y.Z && shasum -a 256 release/pcapanalyzer-X.Y.Z.*
    ```
    Expected: every line `✔`, exit 0. Any `✘` deletes the files: the fix goes in
    a new PR and the build starts again from its merge commit, never from a commit
    made here. `ERROR: Hay cambios sin commitear` is usually the Mac's local
    `frontend/package-lock.json`: look at the diff before discarding anything.
    Write down both sha256 and both sizes.
12. **GitHub Release**, both files at once. Copy the notes to the Mac and put the
    real sha256 where they say `SHA256_TAR` and `SHA256_ZIP`.
    `--target` needs the full SHA:
    ```bash
    cd /Users/sebas/Code/PcapAnalyzer && gh release create vX.Y.Z release/pcapanalyzer-X.Y.Z.tar.gz release/pcapanalyzer-X.Y.Z.zip --target <full commit SHA> --title "PcapAnalyzer X.Y.Z" --notes-file <notes.md> --latest
    ```
    Verify by downloading both files and comparing the sha256 with step 11:
    ```bash
    cd "$(mktemp -d)" && curl -sLO https://github.com/sebaandrada-cell/PcapAnalyzer/releases/download/vX.Y.Z/pcapanalyzer-X.Y.Z.tar.gz -sLO https://github.com/sebaandrada-cell/PcapAnalyzer/releases/download/vX.Y.Z/pcapanalyzer-X.Y.Z.zip && shasum -a 256 *
    ```
    Step 11 left the clone on a detached commit; return to `main`:
    ```bash
    cd /Users/sebas/Code/PcapAnalyzer && git checkout main && git pull
    ```
13. **Repository description**, if the number of detectors changed:
    ```bash
    cd /Users/sebas/Code/PcapAnalyzer && gh repo edit sebaandrada-cell/PcapAnalyzer --description "<text>"
    ```
14. **Gumroad files**, before the texts and in one tab (two tabs saving at once
    put the old texts back). Open
    `https://gumroad.com/products/hspgx/edit/content` in Chrome, where the owner
    is logged in. Upload both files from
    `/Users/sebas/Code/PcapAnalyzer/release` with the `file_upload` tool of the
    Mac session, one at a time (together, Gumroad puts them in an "Untitled"
    folder), delete the OLD rows (`⋮` → "Delete"), "Save changes", then
    **reload and read**: exactly two rows, the `.tar.gz` and the `.zip` of X.Y.Z.
    If a notice says files are attached but not on any page, press its "Remove"
    (permanent), save and reload again.
15. **Gumroad page** (`https://gumroad.com/products/hspgx/edit`): description,
    version and detector count, and covers (the dark one first). Type with the
    browser tool: text inserted with JavaScript is not saved. Then read the
    public page `https://sebaandrada6.gumroad.com/l/hspgx` and check version,
    numbers and covers there.

### C. Landing and record (cloud)

16. **Landing**, only after the GitHub release exists. Apply the patch to
    `frontend/public/landing/index.html` in a PR. Texts are in the HTML
    (English, also in the `<meta>` tags) and in the `ES` object (Spanish). Parity
    check, from the repository root:
    ```bash
    diff <(grep -o 'data-k="[^"]*"' frontend/public/landing/index.html | sed 's/data-k="//;s/"//' | sort -u) <(grep -oE '^\s*"[a-zA-Z0-9_.-]+":' frontend/public/landing/index.html | tr -d ' ":' | sort -u) | grep '^[<>]'
    ```
    Expected, exactly this line and nothing else:
    ```
    > ck.label
    ```
    A `<` line is a key with no Spanish text; any other `>` line is a Spanish
    text with no element. After the merge, read
    https://pcap-analyzer-seven.vercel.app/landing in a browser. Do not republish
    the old copy at https://claude.ai/artifact/NAX5Yw8wfuP86odEKtS7uv: it stays
    frozen with a "this page has moved" notice.
17. **Demo.** https://pcap-analyzer-seven.vercel.app/#demo shows X.Y.Z in the footer.
18. **Record PR** (`export-ignore`, so the sha256 still holds): "Estado" in
    `CLAUDE.md` (version, commit, both sizes and sha256, news, what is pending)
    and the rows of `PLAN-DIFUSION.md`. In the project memory, add the release to
    `releases.md`. Then the release is closed.

## Quick reference

| What | Where | Verified by |
|---|---|---|
| Files | GitHub Releases, `vX.Y.Z` | sha256 of both downloads |
| Gumroad files | `gumroad.com/products/hspgx/edit/content` | two rows after reloading |
| Gumroad page | `sebaandrada6.gumroad.com/l/hspgx` | reading the public page |
| Demo | merge into `main` | footer of `/#demo` in a browser |
| Landing | merge into `main` | parity check, then `/landing` in a browser |
| Record | `CLAUDE.md`, `PLAN-DIFUSION.md`, memory `releases.md` | PR merged |

## Common mistakes

- Uploading only the `.tar.gz`: Windows users need the `.zip`.
- Leaving old rows in Gumroad, or saying "subido" without reloading the page.
  Save can fail silently.
- Quoting the sha256 of a Linux or CI build, or of a build before the last commit.
- Copying the number of detectors or checks from an old text.
- Changing the landing or Gumroad before the release exists on GitHub.
- Adding an internal file without `export-ignore` in `.gitattributes` and
  without extending the must-not-ship list in `scripts/build-release.sh`.
- Treating the owner's OK for one public step as OK for the next one.
