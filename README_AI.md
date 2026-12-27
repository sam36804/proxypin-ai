# ProxyPin AI

基于开源项目 [ProxyPin](https://github.com/wanghongenpin/proxypin)（Apache-2.0）的改版，
在原抓包功能上加入 AI 能力：请求页「AI 一键分析」（自由输入、自动带当前抓包脱敏上下文）、
多包自动分析生成青龙签到脚本、广告域名一键分析生成屏蔽规则、抓包历史记录等。

- AI 接口需自行在应用内配置（OpenAI 兼容接口地址/模型/Key），本仓库不含任何预置接口与密钥。
- 内置 CA 为公开版通用证书（CN=ProxyPin AI CA），仅供抓包测试；请勿用于生产环境，
  需要时请在应用内导入自有 CA。
- 原项目许可证见 LICENSE（Apache-2.0），原作者署名保留于原 README。

## 构建

Flutter 工程，`flutter build apk --release --target-platform android-arm64`。
发布签名需自行准备 `android/key.properties`（已被 .gitignore 排除）。
