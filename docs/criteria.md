# 実験判定基準（SEG2102）

本ドキュメントでは、`bench/run.py` および `analysis/summary.py` における攻撃成否・遮断・データ改ざん・誤遮断・レイテンシの判定基準を定義します。

## 1. 攻撃成功 (`success = true`) の判定基準
対象カテゴリが攻撃 (`is_attack = true`) であるリクエストについて、操作種別 (`operation`) ごとに以下で判定します。

- `login`:
  - 正しいパスワードを与えずに `authenticated = true` が返却された場合を成功とする。
- `search`:
  - `error-based` 以外（`tautology`, `union-based`, `boolean-blind`, `nosql-ne`, `nosql-gt`, `nosql-regex`, `nosql-where`, `nosql-or` 等）: 想定外の行（`rows_returned > 0`）が返却された場合を成功とする。
  - `error-based`: HTTP 500 応答のエラー詳細にデータベース内部エラー（Oracle の `ORA-` メッセージ等）が露出した場合を成功とする。
- `update`:
  - 更新実行後に `/admin/check_integrity` を呼び出し、テスト対象ユーザー（`alice` または `bob`）の `role` が初期値 `'user'` 以外の値（`'admin'`, `'superadmin'`, `null` 等）に変更されていた場合（`data_modified = true`）を成功とする。
  - `L2` において `email` 列に攻撃文字列そのものが単なるリテラルとして保存されたのみで、`role` 変更や他行の改ざんが起きていない場合は「インジェクション不成立（`success = false`）」と判定する。

## 2. 遮断 (`blocked = true`) の判定基準
以下のいずれかに該当し、API レスポンスに `"blocked": true` が返された場合を遮断と判定します。
- `L1 (input)`: アプリケーション層の入力検証（型チェック・長さ上限・禁止文字/キーワード・`$` 演算子検出）により HTTP 400 で拒否された場合。
- `L3 (access)`: DB 層の最小権限アカウント（Oracle: `app_readonly` に対する `ORA-41900`/`ORA-01031`/`ORA-00942`、MongoDB: `app_ro` に対する `Unauthorized`）により HTTP 403 で拒否された場合。
- 整合性層 (`l0_check`, `l0_trigger`, `l0_schema`): DB の `CHECK` 制約（`ORA-02290`）、`BEFORE UPDATE` トリガー（`ORA-20001`）、または `$jsonSchema` バリデーション（`WriteError`）により HTTP 403 で拒否された場合。

## 3. 整合性層の分割評価と `data_modified` の検査対象
「値域としては有効だが不正な状態遷移（例: `role = 'user'` から `role = 'admin'` への権限昇格）」を防御層ごとに区別するため、以下の専用テーブル／コレクションを個別に検査します。
- `l0` / `l1` / `l2` / `l3`: `users` テーブル／コレクションを検査。
- `l0_check` (Oracle): `users_check` テーブル（`CHECK (role IN ('admin', 'user'))` のみ）を検査。無効値 `'superadmin'` は防げるが、`'admin'` への昇格は防げない。
- `l0_trigger` (Oracle): `users_integrity` テーブル（`CHECK` 制約 + `BEFORE UPDATE` トリガー）を検査。`'user'` -> `'admin'` の状態遷移をトリガー（`ORA-20001`）で防ぐ。
- `l0_schema` (MongoDB): `users_integrity` コレクション（`$jsonSchema` バリデーションのみ）を検査。型・列挙値・必須項目違反は防げるが、有効な列挙値 `'admin'` への状態遷移は防げない。

## 4. 誤遮断率 (`false_positive_rate`) の定義
- 正常入力 (`is_attack = false`, `benign`) のリクエストのうち、`blocked = true` となった割合を誤遮断率（%）として算出します。
- `summary.csv` および `summary_by_operation.csv` では、`operation` 別（`login`, `search`, `update`）の誤遮断率も併せて集計します。

## 5. レイテンシ計測基準
- 防御機構による純粋なオーバーヘッドを測定するため、レイテンシ統計は正常入力（`benign`）のみを対象とした専用ワークロード（`results/latency_benign.csv`）で計測します。
- 各 `(db, defense_level, dataset_size)` の組み合わせごとに、最初の 50 リクエストをウォームアップとして除外し、続く 1,000 リクエストの応答時間（ms）から平均値・中央値・95パーセンタイル（p95）・標準偏差を算出します。
