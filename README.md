# Web Reader

GitHub + Renderで公開する、パスワード保護・許可ドメイン方式の簡易記事リーダーです。公開オープンプロキシではありません。指定したHTTPSドメインの記事本文だけを抽出して表示します。

## Render設定
- Runtime: Node
- Build Command: npm install
- Start Command: npm start
- Health Check Path: /health

## 必須の環境変数
- APP_USER: ログイン用ユーザー名
- APP_PASSWORD: 推測されにくい長いパスワード
- ALLOWED_HOSTS: 許可するホスト名をカンマ区切りで指定（例: developer.mozilla.org,wikipedia.org,github.com）

認証情報はGitHubに保存せず、RenderのEnvironmentにだけ設定してください。

## 注意
HTTPSのみ対応。許可リスト以外のドメイン、ログイン必須サイト、JavaScript中心のWebアプリ、動画は対象外です。記事抽出用であり、学校・施設などのアクセス制限を回避するためのものではありません。