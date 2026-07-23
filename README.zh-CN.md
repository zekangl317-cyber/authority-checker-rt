# authority-checker-rt

[English](README.md) | [简体中文](README.zh-CN.md)

一个小型、独立的 C++17 授权证书参考监控器。它不信任证书中的自述结论，而是重新解析规范格式、重算哈希、重建可达性、核验路径与割集见证，并维护严格递增的防重放状态。

## 核心能力

- 规范文本证书与固定资源上限；
- SHA-256 图、正文和源策略绑定复核；
- 必需物理效果路径与禁止路径的独立验证；
- 软件版本、策略版本和可信策略摘要绑定；
- 并发进程下的持久化序列防重放；
- 稳定的 JSON 决策和可区分退出码。

## 构建与测试

```powershell
cmake -S . -B build -G Ninja -DBUILD_TESTING=ON -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

项目不依赖 Python、求解器、机器人框架、云服务、GPU 或硬件。安装后的命令行和 CMake 包也有独立消费测试。完整证书格式见 [docs/certificate-format.md](docs/certificate-format.md)。

## 工程边界

这是可独立检查的授权边界，不是通用形式化证明器、认证安全组件或防篡改存储。生产部署仍需提供可信策略摘要、认证传输和受保护的单调持久化状态。

## 协作

刘泽康负责总体设计与主要实现；史浩轩参与运行时集成和文档核验。职责说明见 [CONTRIBUTORS.md](CONTRIBUTORS.md)。

采用 [MIT License](LICENSE)。
