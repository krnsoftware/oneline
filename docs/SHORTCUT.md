# iOS / macOS Shortcutsから追記

0.1.1 から移行した場合は、既存の token・URL・レスポンス形式をそのまま利用できます。

新規に token を発行・ローテーションする場合は非公開のCLIで以下を実行します:

    ./post.cgi -config /absolute/private/oneline/oneline.json \
      -document-root /absolute/public_html -new-shortcut-token

64文字のtokenが一度だけ表示されます。安全に保管してください。
サーバー側にはSHA-256 digestだけを保持します。再発行は旧tokenを失効させます。

Shortcutsの構成:

1. 入力を要求（またはテキストを音声入力）
2. URL: https://example.com/path/post.cgi
3. URLの内容を取得: POST
   - Header: X-Oneline-Token に token。
   - 本文: フォームの memo フィールドに入力結果。
4. 成功時: HTTP 201、本文は OK<TAB>ID<TAB>RFC3339日時。

このトークンによってメモ閲覧・検索・編集・削除・MCP認証はできません。
