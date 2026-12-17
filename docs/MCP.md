# oneline MCP CGI

MCP (Model Context Protocol) を ChatGPT 等から利用するための独立した CGI。
同じ非公開データと共通の保存処理を使うが、ブラウザや Shortcut の認証は使わない。

## 1. OAuth設定

- MCP未使用時には oneline.json の mcp を null とする。
- mcp/ (0700) を非公開に作成。
- oneline.json.example の mcp 設定を有効にする。
- 次で OAuth client secret を生成して、そのSHA-256の値だけを設定へ記入。

      ./mcp.cgi -new-client-secret

- client_id を自分で決め、ChatGPT側にも同じものを入力する。
- redirect_uri は ChatGPT の当該接続画面に表示される正確な callback URI を指定。
  ワイルドカード不可。初期設定で未知なら仮の値で始め、認可前に実値へ置き換える。
- 認可画面用の独立した passphrase を設定（15文字以上、同じものを2行標準入力へ）。

      ./mcp.cgi -config /absolute/private/oneline/oneline.json \
        -document-root /absolute/public_html -set-mcp-passphrase

  CLIをローカルで実行する場合は、非公開の passphrase.conf をサーバーへ転送する。
  既存 state.json を古いコピーで上書きしない。本操作は既存MCP grantを一括失効させる。

## 2. Apache

公開ディレクトリに mcp.cgi を実行権付きで配置。既存の .htaccess に以下を追加。
絶対パスは置換し、Marimoで動作済みの Authorization の引き渡しと同じ方法を用いる。

    SetEnv ONELINE_CONFIG /absolute/private/oneline/oneline.json
    SetEnvIf Authorization "^(.+)$" HTTP_AUTHORIZATION=$1

必要・許可されている場合だけ AcceptPathInfo On。
DOCUMENT_ROOT と HTTPS=on が CGI に渡ること。

DocumentRoot の .htaccess（例のURLが /oneline/mcp.cgi の場合）:

    RewriteEngine On
    RewriteRule ^\.well-known/oauth-authorization-server/oneline/mcp\.cgi/oauth$ /oneline/mcp.cgi/authorization-metadata [L]
    RewriteRule ^\.well-known/oauth-protected-resource/oneline/mcp\.cgi$ /oneline/mcp.cgi/resource-metadata [L]

既存の Marimo 規則を上書きしない。内部rewriteを使う。
利用できないサーバーでは metadata をCLIで生成して正しい well-known URL で
JSONとして提供する手段もある:

    ./mcp.cgi -config /absolute/private/oneline/oneline.json -document-root /absolute/public_html -metadata authorization
    ./mcp.cgi -config /absolute/private/oneline/oneline.json -document-root /absolute/public_html -metadata resource

公開してよいのは、この2つのメタデータだけ。oneline.json、mcp/、private/ は公開しない。

## 3. 接続

ChatGPT のカスタムMCP接続のURLとして実際の https://<host>/oneline/mcp.cgi を指定。
OAuth (静的client ID/secret) を選択する。client_secret は生成された生値を入力。
認可画面ではMCP専用パスフレーズを入力する。

初回試験:

- 未認証(GET): 401 と WWW-Authenticate: Bearer resource_metadata="..."
- 未認証(POST): initialize / server/discover / tools/list は静的情報のみ。
- 未認証 tools/call: tool error と OAuth challenge。メモ本文は一切返さない。
- 正しいOAuth token: 検索、一覧、許可されたツールのみ実行。

## 4. ツール

| tool | 用途 |
|---|---|
| search | 現在の非削除メモのAND検索（日時も検索可） |
| recent | 直近の非削除メモ |
| append | 1行追記（allow_append: true のときのみ） |
| update | 既存メモの全文置換（allow_update: true のときのみ） |

検索の結果に id と revision が含まれる。update は両方を必須とし、
検索時点から内容が変わっていれば拒否する。修正履歴は通常どおり残る。
削除・復活はMCPからは提供しない。また過去版・削除済みメモはMCPで取得しない。

設定を変更すると既存 grant は無効になり、再認可が必要になる。
OAuth grantは最長90日、access tokenは最長1時間、refresh tokenはローテーション。
パスフレーズ再設定で全grantを失効させる。

## 5. 留意事項

認可コード / PKCE S256 / exact redirect / bearer header / client secret SHA-256 を用いる。
匿名のツール一覧以外の正常なツール実行にOAuthを必要とする。
サーバーごとにCGI、PATH_INFO、Authorization引き渡し、TLS/HTTPS環境の検証が必要。
実サーバーの接続確認前は架空データのみを利用する。
