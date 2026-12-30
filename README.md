# 日記帳

PWA ＋ Supabase（GitHub → Vercel）で動く、自分用の日記帳です。

- 合言葉で端末側で暗号化してから送ります（創作帳と同じ合言葉。鍵の作り方は日記専用）
- Supabaseの `diary-entries` は「読む・追加」だけ可能で、書き換えと削除はできません
- 編集するたびに新しい版を1行追加し、アプリはその日の最新版だけを表示します
- 料理記録（`recipe-log`）は日記画面から編集・追加・削除もできます（料理記録ツールと同じデータ）。ラベル帳（`label-log`）は読み取るだけです

## ファイル

| ファイル | 役割 |
|---|---|
| `index.html` | 画面とアプリ本体 |
| `core.js` | 暗号化、CSV取り込み、集計（画面に依存しない部分） |
| `sw.js` / `manifest.webmanifest` / `icon-*.png` | PWA（ホーム画面に追加、オフライン起動） |
| `schema.sql` | Supabaseのテーブル設定 |
| `schema-duet.sql` | Duetから受け取るためのテーブル設定（`schema.sql` のあとに実行） |

## 設置手順

1. **Supabase**：料理記録と同じプロジェクトで SQL Editor を開き、`schema.sql` を貼り付けて Run
2. **GitHub**：新しいリポジトリ（例：`diary`）を作り、このフォルダの中身をすべて置く
3. **Vercel**：そのリポジトリを Import して Deploy（設定は不要。静的ファイルのみ）
4. **初回起動**：合言葉を2回入力（まだ記録がないので確認のため）
5. **取り込み**：スプレッドシートの2025年・2026年を、それぞれ「ファイル → ダウンロード → カンマ区切り形式（.csv）」で保存
   → アプリの ⚙︎ → 「スプレッドシートから取り込む」で2つまとめて選ぶ → 取り込む
6. ⚙︎ → **守りの確認** を押し、「✓ 守られています」と出ることを確認
7. スマホでは Safari の共有ボタン →「ホーム画面に追加」

2台目の端末では、合言葉を1回入力するだけで開けます（既存の記録で合言葉が正しいか確認します）。

## Duetから書き込む

Duetは公開鍵で暗号化して書き込むだけで、日記は読めません。読めるのは、合言葉で開いた日記帳だけです。

1. `schema-duet.sql` を SQL Editor で Run
2. アプリの ⚙︎ → Duetから書き込む → **公開鍵をコピー** し、Duetに渡す（鍵は最初に押したときに作られます）

公開鍵を知っている人は日記を書き込めるので、**公開鍵をリポジトリなど人目に触れる場所に置かないでください**。

### 暗号化の書き方（1件ごと）

base64はすべて標準形式（`+` `/` と末尾の `=` あり）です。

1. 公開鍵（base64・88文字）を戻すと、P-256の非圧縮形式の公開鍵（65バイト）
2. **1件ごとに新しい**使い捨てのP-256鍵ペアを作る。`epk` ＝ 使い捨て公開鍵（非圧縮65バイト）
3. 共有値 ＝ ECDH(使い捨て秘密鍵, 公開鍵)（32バイト）
4. AES鍵 ＝ HKDF-SHA256(入力 ＝ 共有値, salt ＝ `epk` の65バイト, info ＝ `diary-inbox-v1`, 長さ32バイト)
5. 平文 ＝ UTF-8のJSON `{"title":"見出し","body":"本文"}`（どちらか片方は空でもよい）
6. 暗号文 ＝ AES-256-GCM(`iv` ＝ 乱数12バイト, 追加認証データ ＝ `diary-inbox:2026-01-31` のように日付を付けた文字)。末尾に認証タグ16バイト

### 送り先

`POST {SUPABASE_URL}/rest/v1/diary-inbox`（ヘッダー `apikey: {SUPABASE_KEY}`、`Content-Type: application/json`）

| 列 | 中身 |
|---|---|
| `day` | 日付 `YYYY-MM-DD`（平文。追加認証データの日付と同じにする） |
| `epk` | 使い捨て公開鍵のbase64（88文字） |
| `iv` | base64（16文字） |
| `ciphertext` | 暗号文＋認証タグのbase64 |

Pythonの見本（`cryptography` を使用）：

```python
import os, json, base64
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

def seal(public_key_b64, day, title, body):
    b64 = lambda b: base64.b64encode(b).decode()
    pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), base64.b64decode(public_key_b64))
    eph = ec.generate_private_key(ec.SECP256R1())
    epk = eph.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    key = HKDF(hashes.SHA256(), 32, epk, b"diary-inbox-v1").derive(eph.exchange(ec.ECDH(), pub))
    iv = os.urandom(12)
    data = json.dumps({"title": title, "body": body}, ensure_ascii=False).encode()
    ct = AESGCM(key).encrypt(iv, data, f"diary-inbox:{day}".encode())
    return {"day": day, "epk": b64(epk), "iv": b64(iv), "ciphertext": b64(ct)}
```

`diary-private` は日記帳だけが使います（合言葉で暗号化した秘密鍵）。

### 日記帳に入るまで

- 日記帳を開いて同期したときに、受け取った分を戻し、その日のふつうの日記に足して、合言葉の暗号で `diary-entries` に保存します。見出しと本文の頭に `【クラウディア】` が付きます
- その日に自分の日記があれば、文章はそのまま残し、後ろに足します
- 取り込み済みの印（`refs`）は、その日の版の暗号文の中に入れます。編集や削除をしても引き継ぐので、二重に入ったり、消した分が戻ったりしません。**日記の版を作る処理を足すときは、必ず `refs` を引き継いでください**
- 取り込みの版の時刻は、もとの版の直後（+1ミリ秒）にします。ほかの端末でまだ送っていない編集があれば、そちらが最新になり、その後ろに足し直されます

本当に消したいときは、アプリで日記を直したうえで、管理者として Supabase の `diary-inbox` のその行と、`diary-entries` のその日の古い版を消します。そのあと各端末で ⚙︎ →「全件を読み直す」を押すと、端末に残った暗号文のコピーも消えます。

## 注意

- **合言葉を忘れると復元できません。** ⚙︎ →「書き出す」で時々バックアップを取ってください（書き出したファイルは暗号化されていません）
- `core.js` の `KDF_SALT_B64`・`KDF_ITERATIONS`・`INBOX_INFO` は変更しないでください。変更すると、過去の記録が読めなくなります
- Supabase の URL・キーは `index.html` 冒頭の `SUPABASE_URL` / `SUPABASE_KEY` にあります
