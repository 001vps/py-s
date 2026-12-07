# Security notes

This app exposes administrative operations behind a password login. Treat it as a sensitive administrative interface.

- Set a unique, long `PANEL_PASSWORD` in Hostless environment variables.
- Keep `--no-exec` enabled for public deployments.
- Do not commit credentials or `.env` files.
- Restrict who can access the Hostless app.
- The file manager can modify and delete files under `PANEL_FILE_ROOT`.
- Process termination affects only processes visible and permitted inside the container.
- Hostless container isolation does not grant host-level administration.
