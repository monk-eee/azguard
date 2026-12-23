# Azure SQL sign-in lab

Runs Microsoft's Azure SQL Database container against an Azguard image, with no
proxy between them. It checks signing in, `CREATE USER`, permissions and the
tokens that SQL and Graph must refuse. The results of the last run are in
[ADR-0005](../../docs/adr.d/0005-azure-sql-sign-in.md#results).

CI doesn't run this. The SQL image is over 2 GB and needs 4 GB of memory.

You need Python 3.11, [Podman](https://podman.io) and an x64 machine. From the
repository root:

```sh
podman build --format docker --target source -t localhost/azguard-sql:lab .
python tests/azure-sql/run_lab.py --image localhost/azguard-sql:lab
```

A run takes about ten minutes. Nearly seven of them are spent waiting for a token
to expire. The script exits with 1 if a check fails.

- **Licence.** The script accepts the SQL container's licence for you. Read it on
  the [image page](https://mcr.microsoft.com/artifact/mar/mssql/azure-sql-db-server/about)
  first.
- **Network.** It downloads two images and one NuGet package. The containers then
  run on a private network and publish no ports.
- **Secrets.** It makes new certificates and a new `sa` password for each run. The
  other secrets in the script are made up.
- **Clean-up.** Containers, volumes and the network are named `azguard-sql-lab-` and
  a random suffix. The script removes them at the end, even after a failure. Pass
  `--keep` to look around afterwards.
