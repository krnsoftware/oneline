# oneline v0.2.0 配備・移行

## 初回導入の準備スクリプト（推奨）

Mac上で最新版を取得して `scripts/prepare-deploy.py` を実行すると、公開側と非公開側を分けた配備一式をローカルに生成できます。GoとPython 3が必要です。サーバーへ自動接続・転送しません。

```sh
python3 scripts/prepare-deploy.py \
  --url https://example.com/oneline/index.cgi \
  --private-path /absolute/private/oneline \
  --out "$HOME/oneline-install" \
  --legacy "$HOME/oneliner-backup"
```

- `--legacy` は既存Ruby版のdata/・edits/・private/をダウンロードしたローカルバックアップ。新規インストールなら省略。
- `--artifact-dir /path/to/extracted-artifact` でActionsのビルドを再利用（SHA256検証）。省略時はローカルビルド。
- `--public-path` に公開側のFTPパスを指定できる。非公開側はCGIから見える実際の絶対パスを指定する。
- `--mcp-callback` に実際のChatGPT callback URIを指定するとMCP認証も準備する。必要なら `--allow-append` で追記を許可。省略時は後からMCPを設定。
- 旧認証・Shortcutトークンは維持する。変更時のみ `--reset-login` / `--new-shortcut-token` を指定。
- 出力はGitリポジトリ外の新規ディレクトリに限定。既存ディレクトリは上書きしない。

生成された `DEPLOY-LOCAL.txt` に従い、公開側と非公開側をそれぞれ転送します。秘密情報を含む `*-LOCAL-ONLY.txt` はローカルだけに保存してください。

## 1. ビルドまたは取得

GitHub Actionsの成功した実行結果から配備アーティファクトをダウンロードします。またはMac/Linux上で `sh scripts/build.sh` を実行します。Go 1.23.12 / Linux amd64 / CGO無効です。

`public/` 内の5ファイルのみがWeb側の配備対象です。設定例やこの説明書をWebに置く必要はありません。ZIP解凍後は実行権限を確認してください。CGIは755、CSSとJavaScriptは644を設定します。

## 2. 非公開領域を準備

ホスティングサービスで公開領域と完全に分離された絶対パスを選択します。CGI実行ユーザーが読み書きできることを確認します。

ローカルで非公開ルートの構成を準備する例。GoがあればMacでも管理コマンドを実行できます。サーバー上でシェルが使える場合は、Linux版 index.cgi をCLIとして実行しても構いません。

```sh
umask 077
mkdir -p "$HOME/oneline-private"
cp oneline.json.example "$HOME/oneline-private/oneline.json"
# base_url を本番HTTPS URLへ変更。
chmod 700 "$HOME/oneline-private"
chmod 600 "$HOME/oneline-private/oneline.json"
go run ./cmd/oneline -config "$HOME/oneline-private/oneline.json" -init
```

設定ファイルの親ディレクトリがデータルートです。設定をリクエストやCGIの作業ディレクトリから推定しません。設定例のURLは実際の `index.cgi` のHTTPS URLに変更します。

## 3. Ruby版から移行

既存のインスタンスをいきなり置換しないでください。先に新しいURL・非公開領域で動作確認します。

1. Ruby版への書き込みを停止し、`data/`、`edits/`、`private/` の完全なバックアップを保存。
2. `data/YYYY-MM.txt` と `edits/edits.txt` を新しい非公開ルートの同名ディレクトリにコピー。改行や文字コードを変換しない。
3. 既存ログインを維持するなら `private/auth.conf`、Shortcutsのトークンを維持するなら `private/shortcut.conf` もコピー。ログインセッションはコピーせず、新しいURLでログインし直す方が安全です。旧 setup.key と旧WebセットアップCGIは転送不要。
4. 新しい非公開ルート側のディレクトリを700、すべての実ファイルを600にする。
5. `go run ./cmd/oneline -config /absolute/local/oneline.json -check-data` でレコード数を比較し、検証エラーがないことを確認。破損・重複ID・孤立した履歴イベントがあれば元ファイルを保全して原因を確認する。
6. 非公開ルート一式をサーバーの非公開パスへアップロードする。

旧PBKDF2-HMAC-SHA1認証とShortcuts SHA256 digestはそのまま認識します。新規設定・パスワード変更時はPBKDF2-HMAC-SHA256を使用します。二つのアプリが同じ実データを書き込む運用は想定外です。動作確認完了後、旧版の書き込みを停止したまま転送先を切り替え、旧公開領域の実データはバックアップを確認して撤去してください。

新規ログインを設定する／変更する場合:

```sh
go run ./cmd/oneline -config /absolute/local/oneline.json -set-login LOGIN_NAME
```

パスワード（15文字以上）を標準入力から同じもの2行入力し、EOF（Control-D）。人に見られない場所で実行し、シェル履歴に入れないでください。サーバー上の既存認証ファイルを古いコピーで上書きしないよう注意。旧セッションは無効になります。

Shortcutsトークンの新規発行・変更:

```sh
go run ./cmd/oneline -config /absolute/local/oneline.json -new-shortcut-token
```

出力は秘密。ハッシュを格納した `private/shortcut.conf` のみサーバーの非公開領域に保存。従来のトークンを移行する場合は生成不要です。

## 4. Web側を設定

`public.htaccess.example` を参考にWeb側の .htaccess に以下を追加（既存設定を上書きしない）:

```apache
DirectoryIndex index.cgi
SetEnv ONELINE_CONFIG "/absolute/private/oneline/oneline.json"
SetEnvIf Authorization "^(.+)$" HTTP_AUTHORIZATION=$1
```

実際の非公開パスを指定します。HTTPS=on と DOCUMENT_ROOT がCGIに伝わる必要があります。設定ファイルの親ディレクトリがDocumentRootやCGIディレクトリと重複している場合は503になります。ApacheのAlias等でその非公開領域を別URLから公開しないことも管理者が確認してください。

ブラウザログイン・検索・追記・編集・削除・復活・ShortcutsのPOSTを確認。非認証ではメモ本文が返らないこと、HTTPでは拒否されること、旧公開データが外部から取得できないことを確認してください。

## 5. MCP（任意）

MCPを使用しない場合は `mcp.cgi` を公開しなくても動作します。初期状態ではMCP用の設定・認証がないので503です。

1. `go run ./cmd/oneline-mcp -new-client-secret` でclient_secretとSHA256 digestを生成する。
2. `mcp.json.example` を非公開ルートの `private/mcp.json` にコピーし600にする。client_id、digest、ChatGPTアプリ設定の正確なredirect_uriを記入する。最初は `allow_append: false` を選ぶ。実データ・秘密鍵・生のclient_secretをGitHubに登録しない。
3. `go run ./cmd/oneline-mcp -config /absolute/local/oneline.json -set-passphrase`。通常のブラウザ認証とは別のAI専用パスフレーズを2回入力してEOF。生成された `private/mcp/` を非公開領域の同じ場所へ。新規配備時以外、古いトークン状態のコピーで稼働中の状態を上書きしない。
4. ドメインルートの .htaccess に `root.htaccess.example` の2つのrewriteを実際のMCPパスに合わせて追加。既存Marimoのルールをそのまま維持する。PATH_INFO・Authorizationヘッダ引き渡しが必要。
5. ChatGPT側でカスタムMCP endpoint `https://example.com/oneline/mcp.cgi` を追加し、OAuthのclient_idとsecretを入力。正しいcallback URIを設定する。認可画面にはAI専用のパスフレーズを入力する。

未認証の `GET mcp.cgi` は401、`GET mcp.cgi/resource-metadata` は200の公開メタデータ、匿名 `tools/list` はスキーマのみ、匿名 `tools/call` は認証要求です。データ操作にはすべて有効なBearer tokenが必要です。実際のChatGPTから接続し、架空メモで検索・取得を確認してから本データで使ってください。

- `search`: 現在の削除されていないメモのみ。AND検索、日時・IDで絞り込み。
- `fetch`: IDで現在のメモを取得。
- `append`: `allow_append: true` のときに限り公開。1行追記のみ。
- MCPから過去の版・削除済みメモの取得、編集・削除は不可。

設定上のクライアント情報や権限変更は以前のgrantを無効にします。変更後は再認可。全面失効はAIパスフレーズを再設定します。MCPの認可と通常Webセッションは独立しています。

## 6. 更新・復旧

成功したビルドの `public/` を手動で転送。更新対象は5ファイルのみで、設定やデータ、認証ファイルは上書きしないでください。任意のローカルFTPS更新スクリプト `scripts/deploy-update.sh` もあります。デフォルトはdry-runで、--applyには明示した接続先・公開ディレクトリ・ローカルnetrcが必要です。GitHubへの認証情報登録や自動転送はしません。

旧版への復旧には旧版と旧データのバックアップを使用します。Go版で新たに追記されたデータを復旧前に保存し、同一データへ旧版と新版を同時に書き込ませないでください。
