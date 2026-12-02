# socket-warp

このレポジトリでは、内向き通信が制限された環境で TCP 接続を受け付けているインタフェースに対して、QUIC 接続を用いた安全な TCP 接続を可能とするシステムを提供します。
また、mTLS に用いるクライアント/サーバ証明書の発行と検証には[procube-open/scep](https://github.com/procube-open/scep)の利用を前提としています。

## バージョン

```
cargo 1.76.0 (c84b36747 2024-01-18)
Docker version 25.0.3, build 4debf41
```

## リリース

GitHub Releases で公開するコミットを選び、既存の `v1.3.0` に続く SemVer のタグ（例: `v1.3.1`）を指定してリリースを公開します。バージョン番号は自動採番されません。「Generate release notes」で変更履歴を生成できます。初回は比較対象に `v1.3.0` を指定してください。過去の履歴は [CHANGELOG.md](CHANGELOG.md) に残します。

公開後、GitHub Actions がタグのコミットから `ghcr.io/<owner>/socket-warp` にイメージを公開します。安定版では `1.3.1`、`1.3`、`1`、`latest` を使用します。古い安定版を後から公開しても、新しい版を指す共有タグは巻き戻しません。

RC は `v1.3.1-rc.0` のようなタグで GitHub のプレリリースとして公開します。GHCR には `1.3.1-rc.0` のみを付け、共有タグは更新しません。PR の作成・更新では RC イメージを公開しません。タグとプレリリース設定が一致しない場合は公開に失敗します。

`1.3.1-rc.0` は以前の RC イメージとして公開済みです。今回の変更を RC で公開する場合は `v1.3.1-rc.1` 以降を使用してください。

GitHub Release の公開とイメージの公開は非同期です。公開後に Actions の成功を確認してください。失敗した場合、または複数リリースの同時実行で保留中の実行が置き換わった場合は、該当する Actions の実行を再実行してください。既存の完全版タグは上書きせず、そのイメージを使って必要な共有タグの更新を再試行します。GHCR パッケージへの Actions の書き込み権限が必要です。

### Connector バイナリの配布

GitHub Release の公開時に、コンテナーイメージの公開とは別の workflow で Connector を自動ビルドします。公開済みの Release に対して手動で実行する場合は、GitHub Actions の **Release Connector Binaries** で **Run workflow** を選び、その Release のタグ（例: `v1.3.1`）を入力します。タグのコミットからビルドし、すべてのビルドが成功すると同じ Release にバイナリを追加します。再実行すると同名のバイナリは置き換えられます。Actions にはリポジトリの contents 書き込み権限が必要です。

| OS | アーキテクチャ | バイナリ名の末尾 |
| --- | --- | --- |
| Linux | x86_64 | `x86_64-unknown-linux-musl` |
| Linux | ARM64 | `aarch64-unknown-linux-musl` |
| Linux | ARMv7、ハードウェア浮動小数点 | `armv7-unknown-linux-musleabihf` |
| Windows | x86_64 / ARM64 | `x86_64-pc-windows-msvc.exe` / `aarch64-pc-windows-msvc.exe` |
| macOS | Intel / Apple Silicon | `x86_64-apple-darwin` / `aarch64-apple-darwin` |

ファイル名の先頭は `socket-warp-connector-` です。Linux 向けは musl で静的リンクするため、実行環境の glibc や GCC のランタイムには依存しません。名前解決は DNS と `/etc/hosts` に対応しますが、glibc の NSS モジュールを使用する LDAP や mDNS などには対応しません。macOS 向けは macOS 11 以降を対象とします。Windows では Visual C++ 再頒布可能パッケージが必要になる場合があります。Linux / macOS ではダウンロード後に `chmod +x` で実行権限を付けてください。実行時はカレントディレクトリに `settings.json` を用意します（設定は [sw_connector/settings.json](sw_connector/settings.json) を参照）。

## 構成

socket-warp を構成する概念について記述します。以下は概略図です。
![概略図](/images/socket-warp.png)

赤矢印が TCP Socket であり、これがワープするような振る舞いをします。

### sw-listener と sw-connector

socket-warp は以下の二つの要素により構成されています。

- **socket-warp-listener**: QUIC 接続と API を受け付けている(以下 sw-listener)
- **socket-warp-connector**: クライアント証明書を用いて sw-listener に QUIC 接続する(以下 sw-connector)

接続を受け付けたい環境に sw-listener を置き、接続したいインタフェースが存在する環境に sw-connector を置いて下さい。

### 接続の割り振り

sw-connector が sw-listener に QUIC で接続すると、sw-listener は sw-connector のクライアント証明書に対して SCEP サーバの検証を行い、検証を通過すればその接続に対してクライアントの UID を結びつけます。

#### 補足

同一の UID を持つクライアントで複数の QUIC 接続はできないことに注意して下さい。2 点の sw-connector から同じクライアント証明書を使った場合などは、後から接続した方はエラーとなり接続することができません。

sw-listener は QUIC 接続の切断を検出すると、その UID に対する新しい `/open` を拒否します。
検出までの時間は keep-alive とアイドルタイムアウトに依存します。

### ポート開設

sw-listener は API によるポート開設要求を受け付けており、接続に割り振られた UID 、開設するポート、接続先のアドレスとポートを指定することで TCP 接続を受け付けるようになります。

## サンプル

socket-warp システムの構築例を記述します。以下では sw-listener が`hostname.example.com`というドメイン名を持つことを想定しています。`/etc/hosts`に

```
127.0.0.1 hostname.example.com
```

を追加するか、ドメイン名部分を書き換えるなどで調整を行って下さい。

### クライアント証明書を発行する

まず、sw-connector が接続するためのクライアント証明書を SCEP サーバから発行します。

#### SCEP サーバを構築する

SCEP サーバを構築して下さい。構築方法については scep レポジトリの[README](https://github.com/procube-open/scep/blob/main/README.md)を参照して下さい。

ただし、サーバ証明書も併せて発行するので`SCEP_SIGN_SERVER_ATTRS`を`true`にしてサーバを起動して下さい。

#### クライアントとシークレットを作成する

sw-connector と sw-listener の二つのクライアントを用意して下さい。
CLI で作成する場合は以下の curl コマンドを順に実行して下さい。

**sw-connector 用のクライアントを作成**

```
curl --location 'http://localhost:3000/admin/api/client/add' \
--header 'Content-Type: application/json' \
--data '{
    "uid": "swc-1",
    "attributes": {}
}'
```

**sw-listener 用のクライアントを作成**

```
curl --location 'http://localhost:3000/admin/api/client/add' \
--header 'Content-Type: application/json' \
--data '{
    "uid": "swl-1",
    "attributes": {}
}'
```

**sw-connector 用のシークレットを作成**

```
curl --location 'http://localhost:3000/admin/api/secret/create' \
--header 'Content-Type: application/json' \
--data '{
    "target": "swc-1",
    "secret": "hoge",
    "available_period": "24h"
}'
```

**sw-listener 用のシークレットを作成**

```
curl --location 'http://localhost:3000/admin/api/secret/create' \
--header 'Content-Type: application/json' \
--data '{
    "target": "swl-1",
    "secret": "hoge",
    "available_period": "24h"
}'
```

リクエストの詳細については SCEP の[SERVER.md](https://github.com/procube-open/scep/blob/main/SERVER.md)を参照して下さい。

#### scep クライアントファイルを実行する

scep クライアントファイルをビルドして下さい。実行環境が MacOS の Apple M1 の場合だと scep レポジトリをクローンしたディレクトリ配下で以下のコマンドを実行することでビルドできます。

```

GOOS=darwin GOARCH=arm64 \
 go build -ldflags "\
 -X main.flServerURL=http://localhost:3000/scep \
 -X main.flPKeyFileName=key.pem \
 -X main.flCertFileName=cert.pem \
 -X main.flKeySize=2048 \
 -X main.flOrg=Procube \
 -X main.flCountry=JP \
 -X main.flDNSName=hostname.example.com \
 " -o scepclient-mac ./cmd/scepclient

```

その後、以下を実行することでそれぞれの`cert.pem`と`key.pem`を作成することができます。

```
mkdir swc-1
./scepclient-mac -uid swc-1 -secret hoge -out ./swc-1/
mkdir swl-1
./scepclient-mac -uid swl-1 -secret hoge -out ./swl-1/
```

### sw-listener を起動する

sw-listener でサーバ証明書のパス指定を行うには環境変数を用います。
sw-listner を起動するには、以下のコマンドを順に実行して下さい。

```

cd sw_listener

```

```

cargo build

```

```

SWL_CERT_PATH={サーバ証明書の公開鍵のパス} \
SWL_KEY_PATH={サーバ証明書の秘密鍵のパス} \
SWL_CA_PATH={CA 証明書の公開鍵のパス} \
target/debug/sw_listener

```

### sw-connector を起動する

sw-connector でクライアント証明書のパス指定を行うには`settings.json`というファイルを記述する必要があります。
以下のパラメータをそれぞれ指定して下さい。

- **client_cert_path**: クライアント証明書の公開鍵のパス
- **client_key_path**: クライアント証明書の秘密鍵のパス
- **ca_cert_path**: CA 証明書の公開鍵のパス
- **server_name**: "hostname.example.com",
- **service_port**: 11443

その後、sw-connector をビルドし、起動して下さい。

```

cd sw_connector

```

```

cargo build

```

```

target/build/sw_connector

```

### ポートを開設する

sw-listener にポート開設要求を API で送信します。
curl の場合は以下を実行することで送信できます。

```

curl --location 'http://localhost:8080/open' \
--header 'Content-Type: application/json' \
--data '{
"uid": クライアント名(文字列),
"port": 開設ポート(数字),
"connect_address": 接続先アドレス(文字列),
"connect_port": 接続先ポート(数字)
}'

```

以上で、開設要求を送信した内容で TCP 接続を受け付けるようになります。

## 環境変数

sw-listener は各種パラメータを環境変数で設定することができます。

| 環境変数      | デフォルト値                          | 内容                           |
| ------------- | ------------------------------------- | ------------------------------ |
| SWL_CERT_PATH | ../Certs_and_Key/test/server.crt      | サーバ証明書の公開鍵のパス     |
| SWL_KEY_PATH  | ../Certs_and_Key/test/server.key      | サーバ証明書の秘密鍵のパス     |
| SWL_CA_PATH   | ../Certs_and_Key/test/ca.crt          | ルート証明書のパス             |
| SWL_ADDRS     | 0.0.0.0                               | sw-listener のアドレス         |
| SWL_PORT      | 11443                                 | sw-listener のポート           |
| SWL_SCEP_URL  | http://127.0.0.1:3000/api/cert/verify | 検証しに行く SCEP サーバの URL |
| SWL_KEEP_ALIVE_INTERVAL_SECS | 50 | QUIC keep-alive の送信間隔（秒） |
| SWL_MAX_IDLE_TIMEOUT_SECS | 60 | QUIC アイドルタイムアウト（秒） |
| APIS_ADDRS    | 0.0.0.0                               | API サーバのアドレス           |
| APIS_PORT     | 8080                                  | API サーバのポート             |

QUIC の切断を早く検出したい場合は、例えば `SWL_KEEP_ALIVE_INTERVAL_SECS=5`、
`SWL_MAX_IDLE_TIMEOUT_SECS=15` を指定します。両方とも正の整数で、keep-alive 間隔は
アイドルタイムアウトより短くする必要があります。QUIC の実際のタイムアウトは
listener と connector の短い方が使われ、既存の connector も利用できます。短い値は一時的な通信断による誤切断や
通信量の増加につながるため、環境に合わせて設定し、接続確立から検出までを確認してください。
設定は新しい QUIC 接続に適用されます。

## API

sw-listener が受け付ける API の一覧を以下に記述します。

### ポート開設(POST `/open`)

`/open`では、sw-lisnter に対して TCP 接続のポート開設を要求することができます。
指定した UID の QUIC 接続が存在しない、または切断済みの場合は HTTP 500 と
`No QUIC connection exists for the specified UID.` を返し、ポートや経路を変更しません。
以前は一度接続した後に切断された UID でも `/open` が成功していたため、その挙動に
依存して停止中の connector の経路を事前に作成するクライアントは対応が必要です。

#### リクエスト

リクエストに関して、`Content-Type`ヘッダは`application/json`として、リクエストボディは JSON で以下のパラメータを入力して下さい。

- **uid**(文字列): scep サーバで登録されているクライアントの uid
- **port**(数字): sw-listener が TCP 接続を受け付けるポート番号
- **connect_address**(文字列): sw-connector が接続するアドレス
- **connect_port**(数字): sw-connector が接続するポート番号
- **virtual_host**(文字列、省略可): 転送先を選択するホスト名

同じ `port` に異なる `virtual_host` を指定して複数の転送先を登録できます。HTTP/1.x の `Host` または TLS の SNI を接続時に照合します。同じホストの再登録は転送先を更新します。ホストが一致しない場合や判定できない場合は `virtual_host` を省略したデフォルトの転送先を使用し、デフォルトがなければ接続を閉じます。

ホストの判定には先頭最大 64 KiB を使用し、最大 5 秒待ちます。複数経路がある場合やホスト指定がある場合、サーバーから先に送信するプロトコルではデフォルト経路への接続が最大 5 秒遅れることがあります。TLS の暗号化された SNI は判定できません。転送先は接続単位で決まり、同じ HTTP 接続内の後続リクエストでは再選択されません。`/close` は指定ポートの全経路を閉じます。

### 開設済みポート取得(GET `/list`)

`/list`では、TcpListener を開設する際に`/open`リクエストで送信した JSON オブジェクトが配列でレスポンスされます。

### ポート閉鎖(DELETE `/close`)

`/close`では、sw-listener が開設しているポートを閉じることができます。

#### リクエスト

リクエストに関して、`Content-Type`ヘッダは`application/json`として、リクエストボディは JSON で以下のパラメータを入力して下さい。

- **port**(数字): 閉鎖するポート番号
