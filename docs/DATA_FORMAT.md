# Data format

データはWeb公開領域の外に保管します。0.1.1 の形式から変更はありません。

## メモ本体

`data/YYYY-MM.txt`

1物理行 = 1メモ。フィールド区切りはTAB。

    RFC3339日時<TAB>16桁hex ID<TAB>本文

本文中の改行・TABは保存前に空白へ正規化します。

## 修正イベント

`edits/edits.txt`

    RFC3339日時<TAB>対象ID<TAB>action<TAB>本文

action:

- E: Edit。本文に修正版を保存
- D: Delete。本文は空。tombstoneを追加
- R: Restore。本文は空。削除状態を解除

メモの原文は編集・削除時にも書き換えません。読み込み時にイベントを順番に適用します。
