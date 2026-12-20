# oneline

Database-free, single-user, append-only one-line memo CGI.

1件のメモを1行として月別テキストファイルに追記します。修正・削除・復活は別のイベントログに保存し、元データを書き換えません。

## v0.2.1

Ruby版 v0.1.1 からGoへ移植。外部モジュール・DB・常駐サーバーは不要です。データ形式とShortcuts POST APIは互換で、Web画面も従来と同じ操作体系です。

- 新しい順の一覧、100件ずつ無限スクロール
- 空白・カンマ区切り AND 検索、日時・ID検索、URL自動リンク
- Ajax投稿、修正・削除・復活、履歴・削除済み表示
- 単一ユーザーのフォーム認証、90日セッション
- Shortcutsからのトークン付き追記
- OAuth 2.0 + PKCEのMCP（検索・取得・任意の追記）
- CGI実行ファイル、設定、実データの分離

## 配備構成

Web側に置くのはこの5ファイルとWebサーバーの設定だけです。

```text
<public>/oneline/
    index.cgi
    post.cgi
    mcp.cgi
    style.css
    app.js
    .htaccess
<文書ルート外>/oneline/
    oneline.json
    data/YYYY-MM.txt
    edits/edits.txt
    private/auth.conf
    private/sessions/
    private/shortcut.conf
    private/mcp.json
    private/mcp/
```

CGIは設定をサーバーの環境変数 `ONELINE_CONFIG` から取得し、公開ディレクトリとの重複、ファイルの権限などを確認します。設定がない場合に公開領域へデータを生成することはありません。

## ビルド

`sh scripts/build.sh` でLinux/amd64版を `dist/` に生成します。GitHub Actionsではmain更新時、または手動実行時にテスト・コンパイル・CGI実プロセス試験を実行して、配備用アーティファクトを作成します。サーバーには自動転送しません。

既存の古いLinuxホスティング環境に合わせ、Go 1.23.12を指定しています。このバージョンは現行のセキュリティサポート対象ではありません。Go 1.24以降はLinuxカーネル3.2以上を要求するため、サーバーの対応を確認できれば、サポート中のツールチェーンへの更新を推奨します。

初回導入は `python3 scripts/prepare-deploy.py --help` で配備パッケージの準備手順を確認できます。

- [インストール・移行・MCP連携の手順](docs/DEPLOY.md)
- [データ形式](docs/DATA_FORMAT.md)
- [Shortcuts連携](docs/SHORTCUT.md)

## バックアップ

非公開ルート全体をバックアップしてください。実メモと編集履歴に加え、認証情報も含むため秘密情報として管理します。オンライン状態の複数ファイルを別々にコピーせず、更新を止めてから一括で取得してください。

## 開発

`go test ./...` と `go vet ./...`、`python3 scripts/check-cgi.py dist/public` で検証します。本番データは不要です。

MIT License. See [LICENSE](LICENSE).
