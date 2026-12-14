# DropOff: walkthrough, vulnerability, fix

## 1. The four walkthrough questions (original code)

**Where an uploaded file lands on disk.** `POST /upload` sets `stored = file.filename` (the client's string, unchanged) and writes `UPLOADS / stored`, i.e. `data/uploads/<client filename>`. No sanitising, no uniqueness, no overwrite check. A row `(user_id, stored_name, original_name)` is inserted into `files`, with both names identical.

**How a download request becomes a path.** `GET /download?name=X` runs `os.path.join(str(UPLOADS), X)`, checks `os.path.isfile`, and returns it via `FileResponse`. `X` comes straight from the query string. There is no login check, no database lookup, no containment check. `os.path.join` also discards the left side if `X` is absolute.

**What a signed-in user can list vs. what is only a file on disk.** The home page lists only DB rows where `files.user_id = <me>`. Disk is a different set: everything in `data/uploads/` (every student's files, including ones with no DB row), plus `data/private/`, `dropoff.db` and anything else the process can read. The DB is the only ownership record, and `/download` never consults it, so "my files" is a UI filter, not an access rule.

**What is in `data/` after the first request.** `init_db()` runs on startup and creates:
- `dropoff.db`: tables `users` (maya, devon; unsalted SHA-256 of `campus123`) and `files` (one row for Maya's sample)
- `uploads/lab1-maya.txt`: Maya's seeded sample
- `private/grader.txt`: TA-only note containing the release code `DROP-5521`
- (`.gitkeep` files in both folders)

## 2. Architecture sketch

```
 Browser ──HTTP──► uvicorn :3000 ──► FastAPI app (app.py)
                                        │
   SessionMiddleware (signed cookie: user_id)
                                        │
   routes: GET /  GET|POST /login  POST /logout
           POST /upload   GET /download   GET /health   /static
                       │                         │
              Jinja2 templates            ┌──────┴────────────────────────┐
              (base, home, login)         │ DATA_DIR (docker volume)      │
                                          │  dropoff.db  users, files     │
                                          │  uploads/    student files    │
                                          │  private/    TA-only files    │
                                          └───────────────────────────────┘
 Trust boundary:  [ internet ] │ app code │ DATA_DIR
 Flaw: /download crosses it using a client string as a path.
```

## 3. The vulnerability

**Path traversal / arbitrary file read, with broken access control, in `/download`** (CWE-22, CWE-639), plus the same root cause on write in `/upload` (arbitrary write, overwrite).

Root cause: client-controlled strings are used as filesystem paths, and the file's database ownership record is never checked.

### How to trigger (against the original code; reproduced locally)
No login needed:
```
curl 'http://HOST/download?name=../private/grader.txt'   # TA-only note + code DROP-5521
curl 'http://HOST/download?name=/etc/hostname'           # absolute path escapes UPLOADS
curl -o db.sqlite 'http://HOST/download?name=../dropoff.db'   # users + password hashes
curl 'http://HOST/download?name=lab1-maya.txt'           # another student's work, unauthenticated
```
(If a client normalises `..`, use `--path-as-is` or `%2e%2e%2f`; here the value is in the query string so it passes untouched.)

Write side, as any signed-in user (e.g. devon), upload a file whose multipart filename is `../private/pwned.txt` → it is written into `data/private/`. Uploading `lab1-maya.txt` silently overwrites Maya's file on disk. A filename of `../dropoff.db` would corrupt/replace the database.

Impact: confidentiality loss (grader notes, other students' submissions, DB with unsalted hashes, host files), integrity loss (overwriting submissions or the DB), and the hashes are crackable offline (demo password is `campus123`).

## 4. The fix (`app.py`, `templates/home.html`)

- **No client string becomes a path.** Uploads are stored as `<32 hex random>-<sanitised name>`, opened with mode `"xb"` (never overwrites). The original name is kept only in the DB for display, reduced to its basename with control characters removed.
- **Downloads are by id and ownership-checked.** `GET /download/{file_id}` requires login and does `SELECT … WHERE id = ? AND user_id = ?`. Someone else's id and a nonexistent id both give the same 404.
- **Defence in depth.** `resolve_in_uploads()` resolves symlinks/`..` and requires the file's parent to be exactly `UPLOADS`, so even a bad DB row cannot reach `private/` or the DB.
- 10 MB upload cap; the old `?name=` route is gone. The home page links to `/download/<id>`.

### Verified (ran the app; `exploit.py` before, `verify.py` after)
Before: all four reads returned 200 with contents; traversal upload landed in `private/`; Devon overwrote Maya's file. After: all `?name=` reads fail, anonymous gets a login redirect, traversal upload filename is neutralised, Devon can neither overwrite nor fetch Maya's file, and normal upload → list → download still works with the original filename.

## 5. Other issues noticed (not changed, to keep the patch focused)
- Passwords use unsalted SHA-256; use `hashlib.scrypt`/argon2 with per-user salt.
- `SECRET_KEY` defaults to a public string; session cookies are forgeable if it is not set. Fail startup if unset in production.
- No CSRF protection on `/upload`, `/logout`; no login rate limiting; `private/grader.txt` should live outside `DATA_DIR`'s served tree entirely.
- Dockerfile runs as root with `chmod 777 data`.
- Existing deployments keep old rows/files: old files are still reachable by id for their owner, but any pre-existing sensitive data was exposed and should be rotated (release code, passwords).
