# Hosting the browser interface on Render

`freehand web --hosted` serves the browser interface as a public web service, behind an HTTPS proxy such as
[Render](https://render.com)'s, that only one AT Protocol account can sign in to: the one in
`FREEHAND_ATPROTO_ACCOUNT`. People sign in with their Atmosphere account (the account they use for Bluesky and other
AT Protocol apps) on that account's own sign-in page; Freehand asks only who they are (the `atproto` scope) and keeps
no token.

> Whoever signs in can run any command on the service, as on your own machine (see the
> [security model](security.md)). Keep the account to one you control, with two-factor sign-in turned on.

## Deploy

The repository carries everything Render needs: `render.yaml` (a [Blueprint](https://render.com/docs/blueprint-spec))
and the `Dockerfile` it builds.

1. Push the repository to GitHub, GitLab or Bitbucket.
2. In the Render Dashboard choose **New → Blueprint** and **Connect** the repository. Give the Blueprint a name, pick
   the branch to deploy, and leave **Blueprint Path** at `render.yaml`.
3. Check the resources Render lists and choose **Deploy Blueprint**. Render builds the image, starts the service and
   gives it an address such as `https://freehand-xxxx.onrender.com`.
4. Open that address and sign in with your handle (`marnalun.bsky.social`, for example). You confirm on your
   account's own server, then come back signed in.
5. In **Settings → Models**, add a model service with its API key. The key is saved on the service's disk.

Each push to the branch deploys again; sign-ins, sessions and saved keys stay.

## Configuration

| Variable | |
|---|---|
| `FREEHAND_ATPROTO_ACCOUNT` | The one account that may sign in: a handle (`alice.bsky.social`) or its DID (`did:plc:…`). A DID keeps working when the account changes its handle. Changing it ends every sign-in. |
| `FREEHAND_SESSION_SECRET` | Signs the sign-in cookie; at least 32 characters. The Blueprint generates one. Without it, sign-ins end at each restart. Give it a new value to end every sign-in at once. Freehand removes it from the environment its commands see. |
| `FREEHAND_PUBLIC_URL` | The address people open, if not the `onrender.com` one (`RENDER_EXTERNAL_URL`), such as a [custom domain](https://render.com/docs/custom-domains): `https://freehand.example.org`, with no path. Requests for any other host name are refused. |
| `PORT` | The port to listen on, which Render sets. |
| `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, … | Optional: a model service's key in the environment instead of in Settings. Commands see these, as they do on your own machine. |

A sign-in lasts seven days, until **Sign out** at the foot of the sidebar, or until the secret or the account
changes.

## What the service keeps

The Blueprint mounts a 5 GB persistent disk at `/data`, which is why it asks for a paid instance type (`starter`);
Render's free instances have no disk. `HOME` is `/data/home`, so Freehand's sessions, settings and saved keys
(`/data/home/.freehand`) and git's and ssh's own configuration outlive deploys. Conversations start in `/data/work`;
add a project from the sidebar with any folder on the disk, for example one you cloned there from the terminal.

To use a free instance instead, set `plan: free` and remove the `disk` section. Everything above is then lost
whenever the service restarts or deploys, and Render stops it after 15 minutes without requests.

The image has Python, git, curl and ssh. Add what your projects need to build and test to the `apt-get install` line
of the `Dockerfile`.

## Differences from `freehand web` on your machine

- **ChatGPT sign-in** finishes at an address on the service's own loopback, which your browser cannot reach. Use an
  API key, or a gateway ([gateway.md](gateway.md)).
- **HTML documents** preview as source: their sandboxed server is on the service's loopback too.
- **Preview** of a development server, **Open with default app**, **Show in folder** and **Open in the editor** act on
  the service, not on your computer. Use **Download** to get a file.

## Try it on your machine first

Without `FREEHAND_PUBLIC_URL` or `RENDER_EXTERNAL_URL`, `--hosted` serves `http://127.0.0.1:<port>` only, and signs in
with the AT Protocol's development client, which needs no published address:

```bash
FREEHAND_ATPROTO_ACCOUNT=you.bsky.social freehand web --hosted --port 8080
```

Open `http://127.0.0.1:8080` (not `localhost`: the sign-in comes back to `127.0.0.1`). Installing from source, add the
`hosted` extra, which brings the `cryptography` package the sign-in needs: `uv sync --extra hosted`.
