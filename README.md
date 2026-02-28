# find_static_ip 仕様・使い方

## 概要
`find_static_ip.py` は、LANに接続された機器のIP候補を検出するツールです。  
Web UI と CLI の両方に対応しています。

主な特徴:
- NIC自動選択
- IPv4のアクティブ探索（ARP）
- 受動情報（ARP/NDPキャッシュ）の統合
- ARP不可環境でのICMPフォールバック
- 候補ごとのスコア/確信度/根拠表示
- 日英切替（UI/API）
- オーバーラップ表示（複数ソース一致の可視化）

## 動作要件
- Python 3.9 以上を推奨
- 必須ライブラリ:
  - `Flask`
  - `scapy`
- 任意ライブラリ:
  - `netifaces`（未導入でもフォールバック動作）

インストール例:

```powershell
pip install flask scapy netifaces
```

補足:
- WindowsでARPアクティブ探索の精度を上げるには `Npcap` が必要です。
- 管理者権限なしだと、ARP送信が制限される場合があります。

## 検出ロジック（仕様）
1. 対象インターフェースを決定
2. 指定CIDR（未指定時は自動推定CIDR）に対してアクティブ探索
3. ARPが使えない場合はICMPプローブへフォールバック
4. OSのARP/NDPキャッシュを統合
5. 自端末IPを除外
6. ベンダ推定・逆引き（任意）を付与
7. スコア計算してランキング

## スコアリングと確信度
主な加点要素:
- `arp_active`: +70
- `icmp_probe`: +52
- `arp_cache`: +30
- `ndp_cache`: +28
- `mac`あり: +5
- `vendor`あり: +4
- `hostname`あり: +4
- `iface`あり: +3
- IPv4 private/link-local、IPv6 link-local で追加加点あり
- オーバーラップ加点:
  - 検出ソース数が2以上のとき `+6 * (sources-1)`（上限 +12）

確信度:
- `high`: 75以上
- `medium`: 45以上75未満
- `low`: 45未満

## オーバーラップ機能説明
オーバーラップは「同一IPが複数の独立ソースで同時に観測された度合い」です。  
`overlap_count` で表示されます。

目安:
- 1ソース: 根拠が弱い（キャッシュのみ等）
- 2ソース: 中程度の確信
- 3ソース以上: 強い候補

## 日英切替仕様
- Web UI右上の Language セレクタで `ja/en` を切替
- APIは `lang=ja` / `lang=en` で切替
- CLIは `--lang ja` / `--lang en`
- 切替対象:
  - UI表示文言
  - 警告メッセージ
  - 理由文（`reasons`）

## 起動方法

### Web UI
```powershell
python find_static_ip.py --serve
```

デフォルトURL:
- `http://127.0.0.1:5000`

### CLI（1回実行）
```powershell
python find_static_ip.py --cidr 192.168.11.0/24 --timeout 0.5 --include-ipv6 --resolve --lang ja
```

JSONをファイル出力:
```powershell
python find_static_ip.py --cidr 192.168.11.0/24 --json result.json
```

## CLIオプション
- `--serve`: Flaskサーバー起動
- `--host`: バインドホスト（既定 `127.0.0.1`）
- `--port`: バインドポート（既定 `5000`）
- `--iface`: インターフェース名指定
- `--cidr`: スキャンCIDR（複数指定可）
- `--include-ipv6`: IPv6近傍情報（NDP）を統合
- `--resolve`: 逆引きホスト名を付与
- `--timeout`: ARPタイムアウト秒（`0.3`〜`5.0`にクランプ）
- `--lang`: 出力言語（`en` or `ja`）
- `--json`: JSON出力先（`-` は標準出力）

## API仕様

### GET `/discover`
主API。検出結果の詳細を返します。

クエリパラメータ:
- `iface` (optional): 対象インターフェース
- `cidr` (optional, repeatable): 探索CIDR
- `include_ipv6` (optional): `1/0`, `true/false`
- `resolve` (optional): `1/0`, `true/false`
- `timeout` (optional): 0.3〜5.0
- `lang` (optional): `ja` / `en`

レスポンス例:

```json
{
  "iface": "\\Device\\NPF_{...}",
  "lang": "ja",
  "scanned_cidrs": ["192.168.11.0/24"],
  "own_ips": ["192.168.11.13"],
  "warnings": [],
  "elapsed_ms": 126,
  "results": [
    {
      "ip": "192.168.11.10",
      "ip_version": 4,
      "mac": "ec:74:8c:b1:19:20",
      "iface": "\\Device\\NPF_{...}",
      "hostname": null,
      "vendor": null,
      "rtt_ms": null,
      "sources": ["arp_cache", "icmp_probe"],
      "overlap_count": 2,
      "reason_codes": ["reason_icmp_probe", "reason_arp_cache", "reason_mac_available", "reason_overlap"],
      "reasons": ["ICMPプローブに応答", "ARPキャッシュに存在", "MACアドレス取得済み", "複数の独立ソースで重複検出"],
      "score": 100,
      "confidence": "high"
    }
  ]
}
```

### 互換API
- GET `/scan_preset`: 旧形式互換（`results`のみ）
- GET `/scan`: 旧形式互換（`results`のみ）

## Web UIの使い方
1. `Auto discover` で自動CIDR探索
2. 特定範囲だけ調べる場合はCIDR入力して `Discover with CIDR`
3. 必要に応じて `include IPv6 cache` と `resolve hostnames` をON
4. `Overlap` 列と `Confidence` 列を優先して候補を判断
5. 右上で日英切替

## 既知の注意点
- `No libpcap provider available` 警告時はARPアクティブ探索が制限されることがあります。
- その場合もICMPフォールバック + キャッシュ統合で検出を継続します。
- 大きすぎるCIDR（4096アドレス超）は自動的に除外されます。

## トラブルシュート
- 結果が0件:
  - 管理者権限で再実行
  - より狭いCIDRを手動指定
  - 対象機器に対して一度 `ping` を打ってARPキャッシュを温める
  - WindowsならNpcap導入を検討

