# Backups and restore

A backup is one archive, encrypted with [age](https://age-encryption.org) to a key you hold, with
every row of the database, the sealed secrets of the data folder, `config.json`, the configuration
file and the attachments kept on disk. It works the same on SQLite, PostgreSQL and MySQL.

Two things are never in it, so keep them yourself:

- **`server.key`** (or the value of `KEMLOCK_SERVER_KEY`). It opens the server's secrets and
  authenticates the archive. Store it somewhere else than the backups.
- **The age identity**, the private half of the recipient. Without it no archive opens.

Attachments and Sends kept in an S3 bucket (`KEMLOCK_BLOB_*`) are not copied into the archive:
back the bucket up with its own versioning or replication.

## Turn backups on

```bash
age-keygen -pq=false -o kemlock-backup-identity.txt      # keep this file away from the server
```

`-pq=false` asks for the kind of key backups are encrypted to, `age1` and 58 more characters. Since
1.3 `age-keygen` makes a longer, post-quantum one (`age1pq1…`) without it, which Klavidor can't use
yet. An older `age-keygen` doesn't know the option: leave it out there.

Then, in the admin console (Settings, Backups) or with variables:

| Setting | Default | Meaning |
|---|---|---|
| `KEMLOCK_BACKUP_SCHEDULE` | `off` | `nightly` (03:00 UTC) or `6h` (03:00, 09:00, 15:00, 21:00 UTC) |
| `KEMLOCK_BACKUP_RECIPIENT` | | the public key `age-keygen` printed, `age1…` |
| `KEMLOCK_BACKUP_KEEP` | `30` | 7, 14 or 30 archives |
| `KEMLOCK_BACKUP_DEST` | `<data folder>/backups` | a folder, or `s3://bucket/prefix` |

A bucket also needs `KEMLOCK_BACKUP_S3_ACCESS_KEY_ID` and `KEMLOCK_BACKUP_S3_SECRET_ACCESS_KEY`,
and takes `KEMLOCK_BACKUP_S3_ENDPOINT`, `KEMLOCK_BACKUP_S3_REGION` (default `us-east-1`) and
`KEMLOCK_BACKUP_S3_PATH_STYLE` (default `true`). A folder inside the data folder is lost with the
disk it is on: send backups to another machine or a bucket.

A scheduled backup that fails is tried twice more, five minutes apart, and a server that was off
when one was due makes it a couple of minutes after it starts. On PostgreSQL and MySQL an archive
is also written before an upgrade migrates the database, when a recipient is set.

## The command-line tool

`kemlock-cli` reads the same variables as the server and needs the same database and data folder.
It is in every release archive (`kemlock-<version>-<target>.tar.gz`), and in the `tools` target of
the image, which is not published: build it from a checkout with
`tools/third-party-notices.sh` and then
`docker build -f docker/Dockerfile --target tools -t kemlock-tools .`:

```bash
docker run --rm -v ./kemlock-data:/data -v ./keys:/keys:ro \
  --entrypoint /usr/local/bin/kemlock-cli kemlock-tools <command>
```

A binary run on the host instead needs `KEMLOCK_DATA_FOLDER` pointing at the data folder, the
other `KEMLOCK_*` variables the server has, and to run as the user that owns the files (65532 for
the image).

## Take one now

```bash
kemlock-cli backup
kemlock-cli backup --to /mnt/nas/kemlock --recipient age1…
```

The server may be running.

## Check that it restores

```bash
kemlock-cli restore --check <archive> --identity kemlock-backup-identity.txt --server-key server.key
```

This restores into a scratch folder, starts a read-only server there, checks it answers and removes
it. It touches nothing of the running server. Add `--record` to show the result in the console. Do
it after setting backups up, and again from time to time.

## Restore

`<archive>` is a file: fetch it from the bucket first.

1. Stop the server, every replica of it.
2. Give the tool the same configuration the server has (and, for PostgreSQL or MySQL, an existing
   database, which may be empty).
3. Run

   ```bash
   kemlock-cli restore <archive> --identity kemlock-backup-identity.txt \
     --server-key server.key --yes
   ```

4. Start the server.

The restore replaces every table in one transaction, then puts back the files. It refuses an archive
whose authentication code is missing or wrong (`--allow-unauthenticated` takes one made before
archives carried a code; check it with the drill first).

If a restore is cut off (a power cut, a stopped container) or can't put a file in its place, it
leaves `restore.unfinished` in the data folder and the server doesn't start: the rows and the key
files may not belong together. Once the rows are back the database says so too, so another server
on it with a data folder of its own doesn't start either. Run the same restore again; `restore
--pre-migration` does not stand in for a restore of an archive.

Every device reads everything again after a restore, because it may have seen changes the archive
doesn't have. A device that holds newer signed records than the restored server asks its owner
before going back to them. Both depend on `kemlock-cli restore`: a volume snapshot or a database
dump put back by hand does not tell devices anything, and they can miss later changes. Restore from
an archive where you can.

## Go back after an upgrade

A release that has migrated the database can't be followed by an older one (see "Upgrades" in
[self-hosting.md](self-hosting.md)). On SQLite:

```bash
kemlock-cli restore --pre-migration <the version you upgraded to> --yes
```

puts the copy taken before that upgrade back and moves the database it replaces to
`backups/replaced-<time>.sqlite3`. On PostgreSQL and MySQL, restore the
`kemlock-premigration-…` archive with the previous release's `kemlock-cli` into an empty database.
