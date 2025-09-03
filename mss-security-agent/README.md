# MSS智能安全运营Agent

基于LangChain和DeepSeek-R1的智能安全告警自动分析与处置系统，支持双Kafka架构的企业级安全运营自动化解决方案。

## 🎯 项目目标

解决安全运营中的核心痛点：
- **高风险管理瓶颈**：自动识别和处置高危威胁
- **响应延迟问题**：将平均响应时间压缩至3分钟内  
- **人工策略维护成本**：基于AI的智能决策减少人工干预

## 🏗️ 系统架构

### 双Kafka架构设计
```
APT原始告警 → 原始Kafka集群(DMZ) → 数据中台清洗 → MySQL + 清洗后Kafka(内网) → MSS平台 + Agent
```

**架构优势：**
- 网络隔离：原始Kafka部署在DMZ，清洗后Kafka在安全内网
- 数据质量：Agent仅处理清洗后的高质量告警
- 安全控制：防止原始恶意数据直接进入核心系统

### 核心工作流程

```mermaid
flowchart LR
    A[APT原始告警] --> B[原始Kafka集群]
    B --> C[数据中台清洗]
    C --> D[MySQL存储]
    C --> E[清洗后Kafka集群]
    E --> F[MSS安全平台展示]
    E --> G[Agent消费Kafka接收告警]
    G --> H[分析与研判阶段]
    
    subgraph H[分析与研判阶段]
        H1[情报匹配] --> H2[上下文理解] --> H3[流量分析]
    end
    
    H --> I{研判决策}
    I --|确信为恶意| J[执行处置阶段]
    I --|确信为误报| K[结束流程, 记录日志]
    
    subgraph J[执行处置阶段]
        J1[生成封禁指令] --> J2[调用防火墙API] --> J3[成功封禁]
    end
    
    J3 --> L[生成处置报告]
    K --> L
    L --> M[等待下一条Kafka消息]
```

## 🚀 核心能力

### 智能分析引擎
- **多维度分析**：威胁情报 + 资产上下文 + 流量内容
- **大模型驱动**：DeepSeek-R1提供智能决策能力
- **工具集成**：VirusTotal、CMDB、PCAP分析、防火墙API

### 自动化处置
- **实时封禁**：恶意IP自动封禁，支持时长策略
- **误报识别**：智能识别误报，避免过度防护
- **人工复核**：不确定情况自动转入人工审核

### 企业级特性
- **高并发处理**：支持大规模告警并发处理
- **容错机制**：完善的错误处理和恢复机制
- **监控告警**：全方位监控指标和告警通知
- **审计追踪**：完整的操作审计和日志记录

## 📁 项目结构

```
mss-security-agent/
├── app/                          # 主应用代码
│   ├── main.py                   # FastAPI入口
│   ├── api/                      # API接口
│   ├── core/                     # 核心模块
│   │   ├── config.py             # 配置管理
│   │   ├── logger.py             # 日志模块
│   │   └── kafka_client.py       # Kafka客户端
│   ├── agents/                   # LangChain Agent
│   │   ├── security_agent.py     # 安全分析Agent
│   │   └── prompts.py            # 提示词模板
│   ├── tools/                    # Agent工具
│   │   ├── threat_intel.py       # 威胁情报查询
│   │   ├── cmdb_client.py        # CMDB资产查询
│   │   ├── pcap_analyzer.py      # PCAP流量分析
│   │   └── firewall_controller.py # 防火墙控制
│   ├── models/                   # 数据模型
│   │   ├── alert.py              # 告警模型
│   │   ├── kafka.py              # Kafka模型
│   │   └── report.py             # 报告模型
│   └── services/                 # 业务服务
│       ├── alert_processor.py    # 告警处理
│       └── dlq_processor.py      # 死信队列处理
├── data/                         # 数据目录
│   ├── pcaps/                    # PCAP文件存储
│   ├── reports/                  # 处置报告
│   └── knowledge/                # RAG知识库
├── config/                       # 配置文件
│   └── settings.yaml             # 主配置文件
├── scripts/                      # 部署脚本
├── tests/                        # 测试用例
├── requirements.txt              # Python依赖
├── Dockerfile                    # Docker配置
├── docker-compose.yml            # Docker编排
└── README.md                     # 项目文档
```

## 🛠️ 技术栈

| 组件 | 技术选择 | 作用说明 |
|------|----------|----------|
| **AI引擎** | DeepSeek-R1 | 中文能力强，支持私有部署 |
| **Agent框架** | LangChain | 工具调用、RAG、工作流编排 |
| **消息队列** | Confluent Kafka | 双集群架构，企业级可靠性 |
| **Web框架** | FastAPI | 高性能API服务 |
| **流量分析** | Scapy + TShark | 精准网络协议解析 |
| **数据库** | MySQL | 告警数据持久化存储 |
| **监控** | Prometheus | 系统指标收集与告警 |

## 🔧 安装部署

### 环境要求
- Python 3.11+
- Docker & Docker Compose
- Kafka集群（双集群配置）
- MySQL 8.0+

### 快速启动

1. **克隆项目**
```bash
git clone <repository-url>
cd mss-security-agent
```

2. **配置环境变量**
```bash
cp .env.example .env
# 编辑.env文件，配置必要的API密钥和连接信息
```

3. **Docker部署**
```bash
docker-compose up -d
```

4. **验证部署**
```bash
curl http://localhost:8000/health
```

### 配置说明

#### 必需配置项
- `DEEPSEEK_API_KEY`: DeepSeek API密钥
- `KAFKA_*`: Kafka集群连接配置
- `VIRUSTOTAL_API_KEY`: VirusTotal API密钥
- `FIREWALL_API_*`: 防火墙API配置

#### 可选配置项
- `CMDB_*`: CMDB系统集成
- `ALIENVAULT_API_KEY`: AlienVault威胁情报
- 监控和通知配置

## 📊 性能指标

### 处理能力
- **响应时间**: 平均 < 3分钟
- **并发处理**: 支持5-10个告警并发分析
- **准确率**: 威胁识别准确率 > 92%
- **误报率**: < 5%

### 系统监控
- Kafka消费延迟监控
- Agent处理性能追踪
- 防火墙API调用成功率
- 决策质量评分统计

## 🔍 使用示例

### 告警处理流程

```python
# 1. 告警数据示例
alert_data = {
    "alert_id": "ALERT-2025-0405-001",
    "timestamp": "2025-04-05T10:23:45Z",
    "source_ip": "192.168.10.100",
    "destination_ip": "10.0.5.20",
    "event_type": "web_shell_attempt",
    "severity": "high",
    "description": "Suspicious POST request to /upload.php",
    "pcap_url": "https://storage/pcaps/ALERT-2025-0405-001.pcap"
}

# 2. Agent自动分析
# → 查询威胁情报：VirusTotal + AlienVault
# → 获取资产上下文：CMDB查询目标资产重要性
# → 分析攻击载荷：PCAP流量内容分析

# 3. 智能决策
# → 综合评估：威胁确信度 + 资产重要性 + 攻击复杂度
# → 决策输出：blocked/false_positive/manual_review

# 4. 自动执行
# → 如果决策为blocked：调用防火墙API封禁源IP
# → 生成详细处置报告
# → 发送通知和审计日志
```

### API调用示例

```bash
# 手动处理告警
curl -X POST http://localhost:8000/process-alert \
  -H "Content-Type: application/json" \
  -d '{"alert_id": "TEST-001", "source_ip": "1.2.3.4", ...}'

# 查看处理统计
curl http://localhost:8000/statistics

# 健康检查
curl http://localhost:8000/health
```

## 📈 决策规则

### 立即封禁条件
1. **高置信威胁** + **关键资产**
   - 2+威胁情报源标记恶意 + 目标为关键资产 + PCAP发现攻击载荷
   
2. **明确恶意行为**
   - 3+威胁情报源一致标记 + PCAP确认攻击特征
   
3. **高危攻击类型**
   - Web Shell、命令注入等 + 威胁情报确认

### 误报判定条件
- 所有威胁情报源均未标记 + PCAP无攻击特征
- 单一低置信度情报源 + 非关键资产 + 无攻击载荷
- 已知正常业务流量模式

### 人工复核条件
- 威胁情报结果存在分歧
- 可疑行为但无法确定恶意意图
- 涉及关键资产但证据不充分

## 🔒 安全考虑

### 数据安全
- Kafka传输SSL加密
- API认证和授权控制
- 敏感配置环境变量管理

### 操作安全
- 防火墙操作频率限制
- 封禁操作可回滚机制
- 完整审计日志记录

### 系统安全
- 容器化部署隔离
- 最小权限原则
- 定期安全更新

## 🚨 监控告警

### 关键指标
- **处理延迟**: Kafka消费lag > 1000
- **错误率**: 处理失败率 > 5%
- **API可用性**: 外部API调用失败率 > 10%
- **决策质量**: 置信度异常波动

### 告警通知
- 邮件通知：管理员和安全团队
- 钉钉/企微：即时消息通知
- Webhook：集成SOAR平台

## 🔄 运维管理

### 日常维护
```bash
# 查看实时日志
docker-compose logs -f mss-agent

# 重启服务
docker-compose restart mss-agent

# 查看Kafka消费状态
docker-compose exec mss-agent python -c "
from app.services.alert_processor import get_processing_statistics
print(get_processing_statistics())
"
```

### 故障排查
1. **Kafka连接问题**: 检查网络和认证配置
2. **API调用失败**: 验证密钥和网络连通性
3. **Agent分析异常**: 查看DeepSeek API状态
4. **封禁操作失败**: 检查防火墙API权限

## 📋 最佳实践

### 配置建议
- **生产环境**: 启用SSL、配置监控、设置告警
- **测试环境**: 使用模拟数据、开启详细日志
- **开发环境**: 本地Kafka、Mock外部API

### 性能优化
- 根据告警量调整Kafka分区数
- 合理设置消费者并发数
- 定期清理历史数据和日志

## 🤝 贡献指南

### 开发流程
1. Fork项目并创建功能分支
2. 编写代码和测试用例
3. 确保代码风格符合项目标准
4. 提交Pull Request

### 代码规范
- 使用Black进行代码格式化
- 遵循Python PEP8标准
- 编写完整的文档字符串
- 添加类型注解

## 📞 技术支持

### 联系方式
- **技术交流**: [技术群组链接]
- **问题反馈**: [Issue提交地址]
- **文档更新**: [文档仓库地址]

### 版本更新
- **当前版本**: v1.0.0
- **更新频率**: 月度更新
- **兼容性**: 向后兼容保证

---

## 📄 许可证

本项目采用 [MIT License](LICENSE) 开源协议。

## 🎉 致谢

感谢以下开源项目和技术社区的支持：
- [LangChain](https://github.com/langchain-ai/langchain)
- [DeepSeek](https://www.deepseek.com/)
- [FastAPI](https://fastapi.tiangolo.com/)
- [Apache Kafka](https://kafka.apache.org/)

---

*本项目为企业级安全运营自动化解决方案，适用于中大型企业的安全运营中心（SOC）部署使用。*