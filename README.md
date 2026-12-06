# SEG2102: SQLとNoSQLにおけるインジェクション攻撃の防御手法の比較

Oracle Database Free（SQL）と MongoDB（NoSQL）を対象に、防御レベル別（L0〜L3および整合性層）の攻撃成功率・誤遮断率・整合性違反・レイテンシオーバーヘッドを計測・比較する再現可能な実験環境です。

## ディレクトリ構成
- `docker-compose.yml`: Oracle Database Free (`gvenzl/oracle-free`), MongoDB (`mongo:7`), Python 3.12 + FastAPI API サーバー（すべて `127.0.0.1` にバインド）
- `db/oracle/init.sql`: Oracle スキーマ（`users`, `users_check`, `users_integrity`, `audit_log`, 最小権限ユーザー `app_readonly` への `users_public_view` SELECT + `UPDATE(email)` 付与, トリガー, ストアドプロシージャ）
- `db/mongo/init.js`: MongoDB 初期化（`users`, `users_emails`, `$jsonSchema` 付き `users_integrity`, `app_rw`, カスタムロール `app_l3_role` を持つ `app_ro`）
- `api/main.py`: 防御レベル L0〜L3 および整合性検証用エンドポイント
- `attacks/payloads.json`: SQL / NoSQL 攻撃ペイロード（各種別 3〜4パターン）および多様な `benign` 入力（各55件）
- `seed/seed.py`: 1k / 10k / 100k 件のシードデータ生成スクリプト（`username` インデックス付与）
- `bench/run.py`: 攻撃・整合性検証（各5回）および `benign` 専用レイテンシ計測（ウォームアップ50件除外＋1,000件計測）
- `analysis/summary.py`: 集計 CSV およびグラフ PNG 生成スクリプト
- `docs/criteria.md`: 攻撃成功・遮断・改ざん・被害範囲・誤遮断・レイテンシの判定基準定義
- `docs/limitations.md`: 実験設計および環境上の制約事項
- `SECURITY.md`: 教育目的・ローカル限定実行に関する方針

## 実行手順

### 1. Docker 環境の起動
```bash
docker compose up -d --build
```

ヘルスチェック確認:
```bash
curl -s http://127.0.0.1:8000/health
```

### 2. Python 仮想環境のセットアップ（初回のみ）
```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements-host.txt
```

### 3. ベンチマークの実行
`1k` / `10k` / `100k` の各データサイズについて、シード投入、セキュリティ・整合性テスト（各5回）、`benign` レイテンシ計測（ウォームアップ50件除外＋1,000件計測）を自動実行します。
```bash
.venv/bin/python bench/run.py --sizes 1k 10k 100k --runs 5 --warmup 50 --latency-samples 1000
```

### 4. 集計とグラフ生成
```bash
.venv/bin/python analysis/summary.py
```

出力ファイル（`results/`）:
- `raw.csv`: 全攻撃・整合性テストの生ログ（9,660件）
- `latency_benign.csv`: `benign` 専用レイテンシ計測生データ（24,000件）
- `summary.csv`: 防御レベル別の攻撃成功率・被害範囲・操作別誤遮断率・レイテンシ統計（平均・中央値・p95・標準偏差・95%信頼区間・Mann-Whitney U検定 p値）
- `summary_integrity_overhead.csv`: `update` 操作における整合性層（`l0_check` vs `l0_trigger` 等）のオーバーヘッド比較および検定結果
- `summary_by_attack_type.csv`: 攻撃種別（`attack_type`）ごとの攻撃成功率詳細
- `summary_by_operation.csv`: 操作種別（`operation`）ごとの誤遮断率詳細
- `attack_success_rate.png`: 防御レベル別攻撃成功率の棒グラフ
- `latency_by_defense_level.png`: `benign` 平均レイテンシの防御レベル別比較棒グラフ
- `latency_by_dataset_size.png`: データセットサイズ（1k / 10k / 100k）別レイテンシ折れ線グラフ

### 5. 停止（この実験環境のみ）
```bash
docker compose down
```
