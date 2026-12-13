# Init

`authvora inspect` and `authvora init` prepare a host checkout. They do not migrate and they do not print secrets.

1. `authvora inspect --json` reports the package manager, the framework (`nest`, `next`, `express`, `fastify`, `hono`, or `node`), and whether `payvora` or `filevora` is installed.
2. `authvora init --dry-run` prints the file plan. This is the default.
3. `authvora init --apply` writes `authvora.host.example.ts`, `.env.authvora.example`, and `README.authvora.md` when those files are missing.
4. `--force` overwrites those three files. Without it, existing files stay.
5. `--recipe node|express|nest|next` picks the comment in the host example. `--features` writes those ids into the example env file. Unknown ids fail.
6. `--cwd` selects the directory.

The sample `AUTHVORA_JWT_SECRET` is weak. Replace it, then run `authvora migrate` and `authvora doctor --json`. The command reference is [CLI](../reference/cli.md). Mounts are under `examples/`.
