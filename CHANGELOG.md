# Changelog

## 0.2.1

- Share one input field between post and search modes.
- Save inline edits without reloading the page or losing the loaded list.

## 0.2.0

- Rewrite in Go without third-party dependencies.
- Require a private data root outside the HTTP document root.
- Preserve memo/event formats, legacy browser credentials and Shortcuts API.
- Add MCP search, fetch and optional append with separate OAuth authorization.
- Add Go unit tests, process-level CGI integration tests and GitHub Actions.
- Move initial credential setup/token rotation from web CGI pages to local CLI.

## 0.1.1

- Remove dependency on Ruby's full `cgi` library.
- Add minimal HTTP/form helpers.
- Support URL-encoded and multipart form data.
- Keep memo data, edit events, authentication and Shortcut API unchanged.

## 0.1.0

- Initial packaged release.
