# unikernel-mcp-httpd

汎用OSを介さず、ベアメタル（Rust `#![no_std]`）上で単一バイナリとして動作する **静的HTTPS配信 & MCP（Model Context Protocol）管理専用 Unikernel Webサーバー** です。

PC上の **QEMU (AArch64 `virt`)** および **Raspberry Pi 5（4GB / 有線LAN / HDMIデバッグ対応）** で同一のコアロジックが動作します。

---

## 主な特徴・セキュリティ設計

* **汎用OS・シェル・SSHなし**: `/bin/sh` や動的スクリプト実行エンジン、SSHデーモンが一切存在しないため、構造的にOSコマンドインジェクションやシェル奪取が発生しません。
* **自前OS基盤の実装 (`crates/kernel-os`)**:
  * **MMU & `W^X` 保護**: 4階層アイデンティティページテーブルと `SCTLR_EL1.WXN` により、実行コード（`RX`）、定数（`RO + XN`）、データ・ヒープ・スタック（`RW + XN`）、DMA非キャッシュ領域（`NormalNonCacheable + RW + XN`）、スタックガードページ（未マップ）をハードウェア強制。
  * **自前ヒープアロケータ**: 隣接空きブロック自動結合（Coalescing）とリアルタイム統計機能を備えた `FreeListAllocator`。
  * カーネルスタックの下に64 KiBの未マップ領域を置き、致命的なCPU例外には専用の64 KiBスタックを使います。
  * **協調的タスクスケジューラ**: OSプロセス切り替えのない軽量な `Future` 実行基盤 `CooperativeExecutor`。
* **A/Bスロット型クラッシュセーフ・ファイルシステム & NVMe SSD 自動併用 (`crates/server-core/src/{fs,nvme,storage}.rs`)**:
  * Slot A / Slot B の2面スナップショットと全体 SHA-256 チェックサム検証により、MCPでの更新途中に電源断が起きても直前の正常スロットで自動復旧します。
  * **microSD + PCIe M.2 NVMe SSD 自動切替**:
    * ブートは常に microSD（FAT32 パーティション1）から行います。
    * **NVMe SSD 接続時**: 外部 PCIe x1（M.2 HAT+ 等）に接続された NVMe SSD（512B / 4096B LBA 両対応）を自動検出し、Webページのファイルおよび TLS 証明書を NVMe SSD 側で保管・運用します。未フォーマットの新品 NVMe SSD が接続されていた場合は、初回起動時に microSD パーティション2 から初期設定（固定IP・MCPトークン・初期証明書・初期ページ）を自動コピーしてフォーマットし、以降の稼働中は microSD への書き込みを一切行いません。
    * **NVMe SSD 未接続時**: 自動的に microSD パーティション2 の A/B ストレージへフォールバックし、SDカード単体構成としてそのまま稼働します。
  * 静的ファイルはRAM上にキャッシュされ、高速かつストレージの摩耗を抑えて配信されます。
* **最小ポート開放 & TLS 1.3 無停止ホットリロード**:
  * クライアント向け開放ポートは **TCP 80（HTTPSへの301リダイレクト専用）** と **TCP 443（HTTPS静的配信 + `/_mcp` エンドポイント）** のみ。
  * HTTPの転送先はPi 5では設定済みIPv4アドレス、`cargo xtask run-qemu` では `127.0.0.1` と指定したHTTPSポートです。リクエストの `Host` は転送先に使いません。
  * 静的ページのJavaScriptは同一オリジンの外部ファイルに置いてください。CSPでインラインスクリプトと `onclick` などの属性を禁止し、初期ページに必要なインラインCSSは許可しています。HSTSはサブドメインに拡張しません。
  * 起動時と以降1時間ごとにハードウェア乱数を検査します。再シード時の読み取り失敗や異常値はログに記録し、既存の乱数生成器で稼働を続けます。
  * NTP（UDP 123）は時刻同期中のみ一時バインドし、Originate Timestamp ノンス照合後に即座にクローズします。
  * ARMv8 Cryptography Extensions（Pi 5 ハードウェア AES/SHA2 命令）を有効化した Pure Rust TLS 1.3/1.2 終端（`rustls` Unbuffered API + `rustls-rustcrypto`）とハードウェア真性乱数（`VirtIO-RNG` / `BCM2712 RNG200`）を使用。
* **MCP (Streamable HTTP) による完全リモート管理**:
  * 定数時間 SHA-256 Bearer トークン照合 ＋ 認証失敗時のレートリミット（`429 Too Many Requests`）を搭載。
  * 提供ツール: `list_files`, `read_file`, `put_file`, `delete_file`, `update_tls_cert`, `get_server_status`。
  * MCPのファイルパスはURLエンコードせずUTF-8で渡します。例えば `/資料 1/index.html` はブラウザから `/%E8%B3%87%E6%96%99%201/` でも取得できます。末尾の `/` はMCPでの削除時も `index.html` を指します。
  * `get_server_status` の `security` には起動後の累計を表示します。`mcp_unauthorized_401` は認証ヘッダー欠落を含む401の件数、`mcp_rate_limited_429` は429の件数です。`failed_mcp_auth_attempts` は従来どおり誤ったBearerトークンの試行回数で、これらの応答件数と重複します。`tls_handshake_timeouts` はTLSハンドシェイクの期限超過、`https_request_timeouts` はHTTPS要求のヘッダーまたは本文の受信期限超過を数えます。これらのイベントは件数に集約され、再起動するとゼロに戻ります。

---

## クイックスタート（PC上の QEMU で動作確認）

### 0. 全自動 E2E・セキュリティ・NVMe 検証の実行
> 検証コマンドは `dist/` のQEMU用イメージと認証情報を作り直します。既存データを残す場合は別の作業コピーで実行してください。

QEMU の起動から TCP 80 リダイレクト・TLS 1.3 検証・MCP ページ配置・TLS証明書ホットリロード・SD単独モードの永続化に加え、**仮想 PCIe NVMe SSD 接続時の初回自動ブートストラップ・再起動永続化・SDカード無書き込み検証（全9項目）** までを一括で自動検証できます：
```powershell
cargo xtask verify-qemu-e2e
```

### 1. 対話的なビルドと起動
```powershell
# SD 単独モードで起動
cargo xtask run-qemu --reformat

# 仮想 PCIe NVMe SSD (dist/qemu-nvme.img, 64 MiB) を併用して起動
cargo xtask run-qemu --reformat --with-nvme
```
* 初回実行時に `dist/qemu-storage.img`（32 MiB A/B KVS）と認証情報 `dist/qemu-mcp-credentials.json`、初期自己署名証明書 `dist/qemu-mcp-credentials.bootstrap-cert.pem` が自動生成されます。
* ホストPCの `http://127.0.0.1:8080/` がサーバーの TCP 80 へ、`https://127.0.0.1:8443/` が TCP 443 へ転送されます。

### 2. WebページとMCPエンドポイントの確認例
```powershell
# 1) HTTP (8080) -> HTTPS リダイレクト確認
curl.exe -i http://127.0.0.1:8080/

# 2) HTTPS (8443) 初期ウェルカムページ取得
curl.exe -k https://127.0.0.1:8443/

# 3) MCP (Streamable HTTP) ツール一覧の取得
$creds = Get-Content dist/qemu-mcp-credentials.json | ConvertFrom-Json
curl.exe -k -X POST $creds.mcp_endpoint `
  -H "Authorization: Bearer $($creds.bearer_token)" `
  -H "Content-Type: application/json" `
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'
```

---

## Raspberry Pi 5 実機用 microSD イメージの作成とデプロイ

### 1. 単一 `.img` ファイルのビルド
Pi 5のDTBとDTBOは [公式ファームウェアの固定コミット](https://github.com/raspberrypi/firmware/tree/12de368723b8825d0b06e2227ada0fa5680b55b0/boot) から取得し、キャッシュも含めてSHA-256を照合します。`--offline` では `firmware-cache/bcm2712-rpi-5-b.dtb` と `firmware-cache/overlays/bcm2712d0.dtbo` が両方必要です。ハッシュが異なる場合はビルドが停止します。該当ファイルを退避してオンラインで再実行すると取得し直せます。

ご自宅のLAN環境に合わせて固定IPアドレスとゲートウェイを指定して実行します：

```powershell
cargo xtask build-rpi5-img --ip 192.168.1.50 --prefix 24 --gateway 192.168.1.1 --ntp 162.159.200.1
```

実行すると以下のファイルが出力されます：
* `dist/rpi5-unikernel-httpd.img`（129 MiB：MBR + FAT32ブート領域 + 初期構築済み A/B KVS 領域）
* `dist/rpi5-mcp-credentials.json`（MCPエンドポイントURLと自動生成された256-bit Bearerトークン）
* `dist/rpi5-mcp-credentials.bootstrap-cert.pem`（初期ブートストラップ用自己署名証明書）

### 2. microSD カードへの書き込みと起動（NVMe SSD 併用対応）
1. **Raspberry Pi Imager** を開き、「OSを選ぶ」→ **「カスタムイメージを使う (Use custom)」** から `dist/rpi5-unikernel-httpd.img` を選択します（「OSのカスタマイズ」は不要です）。
2. microSD カードへ書き込み、**Raspberry Pi 5** に挿入して **有線LANケーブル**（必要に応じてデバッグ確認用の **HDMIモニター**）を接続し、電源を投入します。
   * **M.2 NVMe SSD アダプタボードを装着している場合**: `config.txt` に `dtparam=pciex1` が設定済みのため、起動時に外部 PCIe x1 バス上の NVMe SSD を自動認識します。初回起動時に microSD から初期ネットワーク設定・MCPトークン・初期証明書を引き継いで NVMe SSD を自動フォーマットし、以降の Web コンテンツ・TLS 証明書はすべて NVMe SSD に保存されます（稼働中のアクティブバックエンドは MCP の `get_server_status` の `storage.backend` や HDMI 画面ログで確認できます）。
   * **NVMe SSD を装着していない場合**: 外部 PCIe リンク未接続を自動判別し、そのまま microSD 上の A/B ストレージを使用して起動します（同一イメージでどちらの構成でもそのまま動作します）。
3. HDMIモニターには起動シーケンス、MMU `W^X` 有効化、ストレージの選択結果、MACアドレスが表示されます。`Server ONLINE` の表示で通常ログのHDMI出力が終了します。稼働中のNTP同期状態と直近ログはMCPの `get_server_status` で確認できます。panic・CPU例外時はHDMIへの直接出力を試みます。ヘッドレスでも起動し、起動完了時にACT LEDが点灯します。

---

## AIエージェントへの MCP サーバー登録例

イメージの新規作成時は256ビットのランダムトークンを自動生成します。独自に指定する場合は、コマンド履歴に値が残る `--token` よりも `--token-file <ファイル>` を推奨します。空白を含まない表示可能なASCII文字で32バイト以上のランダムな値を1行で用意してください。同一文字だけの値は拒否します。QEMUの既存イメージを再利用するときはトークンを変更しません。

`dist/rpi5-mcp-credentials.json`（QEMU検証時は `dist/qemu-mcp-credentials.json`）に記載された `mcp_endpoint` と `bearer_token` をMCPクライアント設定に追加します。

```json
{
  "mcpServers": {
    "unikernel-httpd": {
      "url": "https://192.168.1.50/_mcp",
      "headers": {
        "Authorization": "Bearer <rpi5-mcp-credentials.json内のbearer_token>"
      }
    }
  }
}
```

> **本番TLS証明書の投入**: 初回起動時はイメージ生成時に作られた自己署名証明書で動作しています。MCPツールの `update_tls_cert` に外部で取得したPEM形式のサーバー証明書チェーン（`cert_pem`）と秘密鍵（`key_pem`）を渡すことで、再起動なしで即座に正規のTLS証明書へ切り替わり、microSDのA/Bストレージにも永続化されます。
>
> 更新前に有効期間と接続先のホスト名またはIPアドレスを確認してください。サーバー側の事前検証は鍵との整合性を確認しますが、有効期間と接続先の一致は判定しません。NTP同期では送信元の暗号学的な認証を行っていません。
