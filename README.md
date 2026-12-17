# oneline

Database-free, single-user, append-only one-line memo CGI.

1件のメモを1行として保存する、単一ユーザー向けのメモシステムです。
0.2.0 は Go への移行版です。0.1.1 の画面・保存形式・Shortcuts API を継承し、
実データを Web 公開領域の外へ分離します。MCP は別の OAuth 認証で利用できます。

## 動作環境

- Go 1.23 以上でビルド（検証: Go 1.23.12 / Linux amd64）。
  実運用ではサーバーに適合する保守中の Go を使用してください。
- Apache 等の CGI、HTTPS、DocumentRoot と非公開領域を分けられるサーバー。
- 実行時の Ruby、Go、外部ライブラリ、データベース、常駐プロセスは不要。
- Go の標準ライブラリのみ。ファイルロックは Unix の flock を使用。

## ファイル構成

公開領域（例: /home/user/public_html/oneline/）

    index.cgi
    post.cgi
    mcp.cgi             # MCPを使う場合
    style.css
    .htaccess          # ONELINE_CONFIGの設定

非公開領域（例: /home/user/oneline/）

    oneline.json       # 0600
    data/              # 0700
      YYYY-MM.txt      # 0600、旧版と同一
    edits/             # 0700
      edits.txt        # 0600、旧版と同一
    private/           # 0700
      auth.conf
      shortcut.conf
      sessions/
      store.lock       # 自動生成
      ...
    mcp/               # 0700
      passphrase.conf  # MCP専用の認証情報
      state.json       # OAuth grant（自動生成）
      ...

公開側に設定、データ、認証情報、ソースを配置する必要はありません。
CGIで設定が欠落した場合、公開領域にデータを新規作成せず HTTP 503 になります。
設定ファイル・保存ディレクトリは DOCUMENT_ROOT の外でなければなりません。
WebサーバーのAlias等による公開は別途防いでください。

## ビルド

    sh scripts/build.sh

標準では Linux amd64 の CGI を dist/public/ に作ります。
GOOS/GOARCH を環境変数で変更できます（例: macOS ARM64でCLI試験）。
3つのCGIは同一のGo実行ファイルです。実行されたURLで機能を分離します。
公開側へは dist/public/ の必要なファイルだけをアップロードします。

## 新規インストール

1. 非公開ディレクトリを作成し、data/, edits/, private/sessions/, mcp/ を
   0700 にする。oneline.json.example を oneline.json にコピーして 0600 にする。
2. base_url は実際の正規の HTTPS index.cgi URL、storage_dir は非公開領域の
   絶対パス（または設定ファイルからの相対パス）。MCP未使用時は mcp を null
   またはフィールドごと省略する。
3. 公開側の .htaccess に root.htaccess.example の設定を既存設定へ追記する。
   サーバー側で HTTPS=on / DOCUMENT_ROOT / HTTP_AUTHORIZATION が正しく渡ること。
4. Web公開領域外のCLIでブラウザパスワードを初期設定する。

       ./index.cgi -config /absolute/private/oneline/oneline.json -document-root /absolute/public_html -init-password -username USER

   同じパスフレーズ（15文字以上）を標準入力から2行、EOFまで入力。
   標準入力のエコーを無効にするなど、端末や履歴への露出を避ける。
   この操作はブラウザ用パスワードの再設定にも使え、既存セッションを失効させます。
5. データを含まない試験環境で動作確認後、通常の index.cgi を開く。

シェルがない場合も、Mac/Linuxで同じ構成を作り、認証情報だけを安全に
転送する方法が使えます。実サーバーの設定パスへ合わせ直してください。
既存の live OAuth state やセッションを古いローカルコピーで上書きしないでください。

## 0.1.1 からの更新

[docs/MIGRATION.md](docs/MIGRATION.md) を参照してください。
メモ、ID、時刻、編集イベント、ブラウザ認証、セッション、Shortcut token digest の
形式はそのままです。旧版パスワードの検証互換性を残していますが、新規作成・変更は
PBKDF2-HMAC-SHA-256 を使用します。旧版CGIとGo版の同時稼働は不可。

## Shortcuts

既存の post.cgi の URL と X-Oneline-Token は変更不要です。
未発行の場合やローテーションする場合は [docs/SHORTCUT.md](docs/SHORTCUT.md) を参照。

## MCP

[docs/MCP.md](docs/MCP.md) を参照。Marimoと同様の静的 OAuth client 登録と
認可コード + PKCE (S256) を利用します。通常のログイン、Shortcut token とは独立。
既定は読み取り専用で、追記・修正の許可は別々に設定できます。
MCPから削除・復活や履歴全文を取り出す操作はありません。

## テスト

    go test ./...
    go test -race ./...
    go vet ./...
    python3 scripts/check-cgi.py ./dist/public/index.cgi

最後の試験はホスト上で実行可能なビルドを使用します。試験は架空データのみ。

## データ形式・バックアップ

[docs/DATA_FORMAT.md](docs/DATA_FORMAT.md) を参照。
非公開保存領域全体をアクセス停止中に安全な場所へバックアップしてください。
MCPの state.json も認証に関わるため機密情報です。

## License

MIT License. See [LICENSE](LICENSE).
