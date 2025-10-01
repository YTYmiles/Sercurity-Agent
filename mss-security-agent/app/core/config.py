"""
""""""
MSS智能安全运营Agent - 核心配置模块
提供统一的配置管理，包括Kafka、DeepSeek模型、数据库等配置
"""

import os
from typing import Optional, Dict, Any, List
from pydantic import BaseSettings, Field, validator
from dotenv import load_dotenv
import yaml

# 加载环境变量
load_dotenv()


class KafkaConfig(BaseSettings):
    """Kafka集群配置"""
    
    # 清洗后Kafka集群配置（Agent消费）
    bootstrap_servers: str = Field(
        default="kafka-cleaned.corp.local:9092",
        env="KAFKA_BOOTSTRAP_SERVERS"
    )
    topic: str = Field(
        default="cleaned-security-alerts",
        env="KAFKA_TOPIC"
    )
    group_id: str = Field(
        default="mss-agent-group",
        env="KAFKA_GROUP_ID"
    )
    
    # 安全配置
    security_protocol: str = Field(
        default="SASL_SSL",
        env="KAFKA_SECURITY_PROTOCOL"
    )
    sasl_mechanism: str = Field(
        default="PLAIN",
        env="KAFKA_SASL_MECHANISM"
    )
    sasl_username: str = Field(
        default="mss-agent",
        env="KAFKA_SASL_USERNAME"
    )
    sasl_password: str = Field(
        default="",
        env="KAFKA_SASL_PASSWORD"
    )
    ssl_ca_location: str = Field(
        default="/path/to/ca.pem",
        env="KAFKA_SSL_CA_LOCATION"
    )
    
    # 消费者配置
    auto_offset_reset: str = Field(
        default="earliest",
        env="KAFKA_AUTO_OFFSET_RESET"
    )
    enable_auto_commit: bool = Field(
        default=True,
        env="KAFKA_ENABLE_AUTO_COMMIT"
    )
    auto_commit_interval_ms: int = Field(
        default=5000,
        env="KAFKA_AUTO_COMMIT_INTERVAL_MS"
    )
    session_timeout_ms: int = Field(
        default=30000,
        env="KAFKA_SESSION_TIMEOUT_MS"
    )
    max_poll_interval_ms: int = Field(
        default=300000,
        env="KAFKA_MAX_POLL_INTERVAL_MS"
    )
    
    # DLQ配置
    dlq_topic: str = Field(
        default="mss-agent-dlq",
        env="KAFKA_DLQ_TOPIC"
    )
    
    class Config:
        env_prefix = "KAFKA_"


class RawKafkaConfig(BaseSettings):
    """原始Kafka集群配置（数据中台使用）"""
    
    bootstrap_servers: str = Field(
        default="kafka-raw.corp.local:9092",
        env="RAW_KAFKA_BOOTSTRAP_SERVERS"
    )
    topic: str = Field(
        default="raw-security-alerts",
        env="RAW_KAFKA_TOPIC"
    )
    group_id: str = Field(
        default="data-platform-cleaner",
        env="RAW_KAFKA_GROUP_ID"
    )
    
    # DMZ区域的安全配置相对简单
    security_protocol: str = Field(
        default="SSL",
        env="RAW_KAFKA_SECURITY_PROTOCOL"
    )
    ssl_ca_location: str = Field(
        default="/path/to/ca.pem",
        env="RAW_KAFKA_SSL_CA_LOCATION"
    )
    ssl_certificate_location: str = Field(
        default="/path/to/service.cert",
        env="RAW_KAFKA_SSL_CERTIFICATE_LOCATION"
    )
    ssl_key_location: str = Field(
        default="/path/to/service.key",
        env="RAW_KAFKA_SSL_KEY_LOCATION"
    )
    
    class Config:
        env_prefix = "RAW_KAFKA_"


class DeepSeekConfig(BaseSettings):
    """DeepSeek模型配置"""
    
    api_key: str = Field(
        default="",
        env="DEEPSEEK_API_KEY"
    )
    api_base: str = Field(
        default="https://api.deepseek.com/v1",
        env="DEEPSEEK_API_BASE"
    )
    model_name: str = Field(
        default="deepseek-chat",
        env="DEEPSEEK_MODEL_NAME"
    )
    max_tokens: int = Field(
        default=2048,
        env="DEEPSEEK_MAX_TOKENS"
    )
    temperature: float = Field(
        default=0.1,
        env="DEEPSEEK_TEMPERATURE"
    )
    timeout: int = Field(
        default=60,
        env="DEEPSEEK_TIMEOUT"
    )
    
    @validator('api_key')
    def api_key_must_not_be_empty(cls, v):
        if not v:
            raise ValueError('DeepSeek API key不能为空')
        return v
    
    class Config:
        env_prefix = "DEEPSEEK_"


class DatabaseConfig(BaseSettings):
    """MySQL数据库配置"""
    
    host: str = Field(
        default="mysql.corp.local",
        env="MYSQL_HOST"
    )
    port: int = Field(
        default=3306,
        env="MYSQL_PORT"
    )
    database: str = Field(
        default="security_alerts",
        env="MYSQL_DATABASE"
    )
    username: str = Field(
        default="alert_writer",
        env="MYSQL_USERNAME"
    )
    password: str = Field(
        default="",
        env="MYSQL_PASSWORD"
    )
    charset: str = Field(
        default="utf8mb4",
        env="MYSQL_CHARSET"
    )
    
    # 连接池配置
    pool_size: int = Field(
        default=10,
        env="MYSQL_POOL_SIZE"
    )
    max_overflow: int = Field(
        default=20,
        env="MYSQL_MAX_OVERFLOW"
    )
    
    class Config:
        env_prefix = "MYSQL_"


class ThreatIntelConfig(BaseSettings):
    """威胁情报API配置"""
    
    # VirusTotal配置
    virustotal_api_key: str = Field(
        default="",
        env="VIRUSTOTAL_API_KEY"
    )
    virustotal_base_url: str = Field(
        default="https://www.virustotal.com/vtapi/v2",
        env="VIRUSTOTAL_BASE_URL"
    )
    
    # 其他威胁情报源
    alienvault_api_key: str = Field(
        default="",
        env="ALIENVAULT_API_KEY"
    )
    
    # 超时设置
    request_timeout: int = Field(
        default=30,
        env="THREAT_INTEL_TIMEOUT"
    )
    
    class Config:
        env_prefix = "THREAT_INTEL_"


class CMDBConfig(BaseSettings):
    """CMDB资产管理配置"""
    
    api_base_url: str = Field(
        default="https://cmdb.corp.local/api/v1",
        env="CMDB_API_BASE_URL"
    )
    api_key: str = Field(
        default="",
        env="CMDB_API_KEY"
    )
    timeout: int = Field(
        default=30,
        env="CMDB_TIMEOUT"
    )
    
    class Config:
        env_prefix = "CMDB_"


class FirewallConfig(BaseSettings):
    """防火墙API配置"""
    
    api_base_url: str = Field(
        default="https://firewall.corp.local/api/v1",
        env="FIREWALL_API_BASE_URL"
    )
    api_key: str = Field(
        default="",
        env="FIREWALL_API_KEY"
    )
    username: str = Field(
        default="",
        env="FIREWALL_USERNAME"
    )
    password: str = Field(
        default="",
        env="FIREWALL_PASSWORD"
    )
    timeout: int = Field(
        default=30,
        env="FIREWALL_TIMEOUT"
    )
    
    # 封禁策略配置
    default_block_duration: int = Field(
        default=3600,  # 1小时
        env="FIREWALL_DEFAULT_BLOCK_DURATION"
    )
    
    class Config:
        env_prefix = "FIREWALL_"


class StorageConfig(BaseSettings):
    """存储配置"""
    
    # PCAP存储
    pcap_storage_url: str = Field(
        default="https://internal-storage.corp.local",
        env="PCAP_STORAGE_URL"
    )
    storage_api_key: str = Field(
        default="",
        env="STORAGE_API_KEY"
    )
    
    # 本地存储路径
    data_dir: str = Field(
        default="./data",
        env="DATA_DIR"
    )
    pcap_dir: str = Field(
        default="./data/pcaps",
        env="PCAP_DIR"
    )
    reports_dir: str = Field(
        default="./data/reports",
        env="REPORTS_DIR"
    )
    
    class Config:
        env_prefix = "STORAGE_"


class AppConfig(BaseSettings):
    """应用配置"""
    
    # 应用基础信息
    app_name: str = Field(
        default="MSS Security Agent",
        env="APP_NAME"
    )
    version: str = Field(
        default="1.0.0",
        env="APP_VERSION"
    )
    debug: bool = Field(
        default=False,
        env="DEBUG"
    )
    
    # FastAPI配置
    host: str = Field(
        default="0.0.0.0",
        env="HOST"
    )
    port: int = Field(
        default=8000,
        env="PORT"
    )
    
    # 日志配置
    log_level: str = Field(
        default="INFO",
        env="LOG_LEVEL"
    )
    log_file: str = Field(
        default="./logs/mss-agent.log",
        env="LOG_FILE"
    )
    
    # 监控配置
    enable_metrics: bool = Field(
        default=True,
        env="ENABLE_METRICS"
    )
    metrics_port: int = Field(
        default=9090,
        env="METRICS_PORT"
    )
    
    class Config:
        env_prefix = "APP_"


class Settings(BaseSettings):
    """总配置类"""
    
    # 各模块配置
    kafka: KafkaConfig = KafkaConfig()
    raw_kafka: RawKafkaConfig = RawKafkaConfig()
    deepseek: DeepSeekConfig = DeepSeekConfig()
    database: DatabaseConfig = DatabaseConfig()
    threat_intel: ThreatIntelConfig = ThreatIntelConfig()
    cmdb: CMDBConfig = CMDBConfig()
    firewall: FirewallConfig = FirewallConfig()
    storage: StorageConfig = StorageConfig()
    app: AppConfig = AppConfig()
    
    def load_from_yaml(self, yaml_path: str) -> None:
        """从YAML文件加载配置"""
        if os.path.exists(yaml_path):
            with open(yaml_path, 'r', encoding='utf-8') as f:
                yaml_config = yaml.safe_load(f)
                
            # 更新各模块配置
            for module_name, module_config in yaml_config.items():
                if hasattr(self, module_name):
                    current_module = getattr(self, module_name)
                    for key, value in module_config.items():
                        if hasattr(current_module, key):
                            setattr(current_module, key, value)
    
    def get_kafka_consumer_config(self) -> Dict[str, Any]:
        """获取Kafka消费者配置字典"""
        config = {
            'bootstrap.servers': self.kafka.bootstrap_servers,
            'group.id': self.kafka.group_id,
            'auto.offset.reset': self.kafka.auto_offset_reset,
            'enable.auto.commit': self.kafka.enable_auto_commit,
            'auto.commit.interval.ms': str(self.kafka.auto_commit_interval_ms),
            'session.timeout.ms': str(self.kafka.session_timeout_ms),
            'max.poll.interval.ms': str(self.kafka.max_poll_interval_ms),
        }
        
        # 添加安全配置
        if self.kafka.security_protocol != "PLAINTEXT":
            config.update({
                'security.protocol': self.kafka.security_protocol,
                'sasl.mechanisms': self.kafka.sasl_mechanism,
                'sasl.username': self.kafka.sasl_username,
                'sasl.password': self.kafka.sasl_password,
                'ssl.ca.location': self.kafka.ssl_ca_location,
            })
        
        return config
    
    def get_kafka_producer_config(self) -> Dict[str, Any]:
        """获取Kafka生产者配置字典"""
        config = {
            'bootstrap.servers': self.kafka.bootstrap_servers,
            'acks': 'all',
        }
        
        # 添加安全配置
        if self.kafka.security_protocol != "PLAINTEXT":
            config.update({
                'security.protocol': self.kafka.security_protocol,
                'sasl.mechanisms': self.kafka.sasl_mechanism,
                'sasl.username': self.kafka.sasl_username,
                'sasl.password': self.kafka.sasl_password,
                'ssl.ca.location': self.kafka.ssl_ca_location,
            })
        
        return config


# 全局设置实例
settings = Settings()

# 尝试从配置文件加载
config_path = os.getenv('CONFIG_PATH', './config/settings.yaml')
if os.path.exists(config_path):
    settings.load_from_yaml(config_path)