# Ruby 0.1.1 → Go 0.2.0 移行

本番データを変換する必要はありません。data/, edits/, private/ のファイルを
そのまま非公開領域へ移します。既存のメモと履歴、ログイン、Shortcutsを継承します。

## 1. 事前準備

- 旧版の Web 投稿/編集と Shortcut 投稿を止め、MCP 等も接続していない状態にする。
- 旧版の実データ、設定、CGIとCSSを非公開の別媒体にバックアップ。
- 旧データをGitへ入れない。配備パッケージに含めない。
- まず架空データの試験環境で Go 版を確認する。

## 2. データコピー

サーバーで Python 3 が使える場合は以下（絶対パスは置換）。

    python3 scripts/migrate.py \
      --source /absolute/public_html/oneline \
      --target /absolute/private/oneline \
      --document-root /absolute/public_html

対象は未作成のディレクトリのみ。data / edits / private のファイルをコピーして
SHA-256 を比較し、元のファイルを変更しません。コピー先のディレクトリは0700、
ファイルは0600です。シンボリックリンクを拒否します。
旧CGIの書き込みを停止したまま実行してください。

シェルがないホスティングでは FTP/SFTP 等で data, edits, private を
非公開領域へコピーしても構いません。ローカルでデータのハッシュを比較すること、
公開領域へ戻さないこと、権限を保持すること。private/sessions を空の場合も作る。
MCP用の mcp/ は新規に作成する（0700）。

## 3. 初回配備

- 非公開領域に oneline.json を配置し、base_url を従来の index.cgi URL にする。
  最初は mcp を null としてブラウザとShortcutだけを確認することを推奨。
- ONELINE_CONFIG は公開側 .htaccess の SetEnv で絶対パスを指定。
- 公開側では index.cgi / post.cgi を Goバイナリに置き換え、style.cssを配置。
  Go版では setup.cgi / shortcut_setup.cgi / oneline_http.rb は不要。
  旧setup系CGIは公開側から除去する。
- 公開側への配備前に、旧版の投稿口が残っていないことを確認する。
  旧Rubyと新Goを同じデータに対して同時に動かすことは禁止。
- 既存パスワード、必要に応じてブラウザセッション、直近/検索/履歴/復活、
  既存Shortcuts投稿を試験。新規ファイルが非公開領域だけに生成されること。
  CLI確認用:

      ./index.cgi -config /absolute/private/oneline/oneline.json \
        -document-root /absolute/public_html -check

  このコマンドはメモ形式として読めるレコード数を表示（破損検査の完全保証ではない）。

## 4. 公開領域から実データを除去

非公開領域のコピー・動作とバックアップを確認できた後、
旧公開側の data/, edits/, private/ の残存ファイルを取り除く。
万一のためのバックアップも非公開領域に置く。
ブラウザなどから旧URLへの直接アクセスが403/404になること、
サーバーのAliasで新しいデータパスが公開されていないことを確認する。

旧版を再稼働する必要があれば、まず新Go版への書き込みを停止する。
新旧の差分を含む最新の非公開バックアップを作る。
旧版は元の公開側配置を前提にするため、そのまま戻すのではなく、
非公開化した構成での復旧を検討する。

## 5. MCP

[docs/MCP.md](MCP.md) に従い、まず読み取り専用で試験する。
新しい認証にはブラウザ用パスワードを再利用しない。
