"""
""""""
MSS智能安全运营Agent - Kafka相关数据模型
定义Kafka消息、元数据和配置的标准结构
"""

from typing import Optional, Dict, Any, List
from datetime import datetime
from enum import Enum
from pydantic import BaseModel, Field, validator


class MessageStatus(str, Enum):
    """消息状态枚举"""
    PENDING = "pending"
    PROCESSING = "processing"
    PROCESSED = "processed"
    FAILED = "failed"
    RETRY = "retry"
    DLQ = "dlq"


class TopicType(str, Enum):
    """主题类型枚举"""
    RAW_ALERTS = "raw-security-alerts"
    CLEANED_ALERTS = "cleaned-security-alerts"
    DLQ = "mss-agent-dlq"
    METRICS = "mss-agent-metrics"


class KafkaMessage(BaseModel):
    """Kafka消息基础模型"""
    
    # 消息内容
    key: Optional[str] = Field(None, description="消息键")
    value: Dict[str, Any] = Field(..., description="消息值")
    headers: Optional[Dict[str, str]] = Field(None, description="消息头")
    
    # 元数据
    topic: str = Field(..., description="主题名称")
    partition: Optional[int] = Field(None, description="分区号")
    offset: Optional[int] = Field(None, description="偏移量")
    timestamp: Optional[datetime] = Field(None, description="消息时间戳")
    
    # 处理信息
    status: MessageStatus = Field(default=MessageStatus.PENDING, description="处理状态")
    retry_count: int = Field(default=0, description="重试次数")
    last_error: Optional[str] = Field(None, description="最后一次错误")
    
    class Config:
        json_encoders = {
            datetime: lambda v: v.isoformat()
        }


class AlertMessage(KafkaMessage):
    """告警消息模型"""
    
    # 告警特定字段
    alert_id: str = Field(..., description="告警ID")
    source_ip: str = Field(..., description="源IP")
    event_type: str = Field(..., description="事件类型")
    severity: str = Field(..., description="严重程度")
    
    @validator('alert_id')
    def validate_alert_id(cls, v):
        """验证告警ID格式"""
        if not v or len(v.strip()) == 0:
            raise ValueError('告警ID不能为空')
        return v.strip()
    
    def get_routing_key(self) -> str:
        """
        获取路由键
        
        Returns:
            路由键字符串
        """
        return f"{self.severity}.{self.event_type}.{self.source_ip}"
    
    def is_high_priority(self) -> bool:
        """
        判断是否为高优先级消息
        
        Returns:
            是否为高优先级
        """
        high_priority_severities = {"high", "critical"}
        high_priority_events = {
            "web_shell_attempt", 
            "command_injection", 
            "malware_detected",
            "data_exfiltration"
        }
        
        return (self.severity in high_priority_severities or 
                self.event_type in high_priority_events)


class DLQMessage(BaseModel):
    """死信队列消息模型"""
    
    # 原始消息信息
    original: Dict[str, Any] = Field(..., description="原始消息")
    
    # 错误信息
    error: Dict[str, Any] = Field(..., description="错误详情")
    
    # DLQ元数据
    dlq_metadata: Dict[str, Any] = Field(..., description="DLQ元数据")
    
    # 处理信息
    retry_attempts: int = Field(default=0, description="重试次数")
    max_retries: int = Field(default=3, description="最大重试次数")
    next_retry_at: Optional[datetime] = Field(None, description="下次重试时间")
    
    def can_retry(self) -> bool:
        """
        判断是否可以重试
        
        Returns:
            是否可以重试
        """
        return self.retry_attempts < self.max_retries
    
    def increment_retry(self) -> None:
        """增加重试次数"""
        self.retry_attempts += 1
        
        # 设置下次重试时间（指数退避）
        import math
        delay_seconds = min(300, 30 * math.pow(2, self.retry_attempts - 1))
        self.next_retry_at = datetime.utcnow() + datetime.timedelta(seconds=delay_seconds)


class ConsumerGroupInfo(BaseModel):
    """消费者组信息"""
    
    group_id: str = Field(..., description="消费者组ID")
    topics: List[str] = Field(..., description="订阅主题列表")
    
    # 状态信息
    state: str = Field(default="Unknown", description="消费者组状态")
    members: List[Dict[str, Any]] = Field(default_factory=list, description="成员列表")
    
    # 偏移量信息
    partition_assignments: Dict[str, List[int]] = Field(
        default_factory=dict, 
        description="分区分配"
    )
    lag_info: Dict[str, int] = Field(default_factory=dict, description="延迟信息")
    
    def get_total_lag(self) -> int:
        """
        获取总延迟
        
        Returns:
            总延迟消息数
        """
        return sum(self.lag_info.values())
    
    def is_healthy(self, max_lag: int = 1000) -> bool:
        """
        判断消费者组是否健康
        
        Args:
            max_lag: 最大允许延迟
            
        Returns:
            是否健康
        """
        total_lag = self.get_total_lag()
        return (self.state == "Stable" and 
                len(self.members) > 0 and 
                total_lag <= max_lag)


class TopicInfo(BaseModel):
    """主题信息"""
    
    name: str = Field(..., description="主题名称")
    partition_count: int = Field(..., description="分区数量")
    replication_factor: int = Field(..., description="副本因子")
    
    # 配置信息
    configs: Dict[str, str] = Field(default_factory=dict, description="主题配置")
    
    # 统计信息
    message_count: Optional[int] = Field(None, description="消息总数")
    size_bytes: Optional[int] = Field(None, description="主题大小（字节）")
    
    # 分区详情
    partition_details: List[Dict[str, Any]] = Field(
        default_factory=list, 
        description="分区详情"
    )
    
    def get_size_mb(self) -> Optional[float]:
        """
        获取主题大小（MB）
        
        Returns:
            主题大小（MB）
        """
        if self.size_bytes is not None:
            return self.size_bytes / (1024 * 1024)
        return None


class ProducerMetrics(BaseModel):
    """生产者指标"""
    
    # 基础指标
    messages_sent: int = Field(default=0, description="发送消息数")
    bytes_sent: int = Field(default=0, description="发送字节数")
    errors_count: int = Field(default=0, description="错误数量")
    
    # 性能指标
    avg_send_time_ms: Optional[float] = Field(None, description="平均发送时间（毫秒）")
    throughput_msg_per_sec: Optional[float] = Field(None, description="吞吐量（消息/秒）")
    
    # 队列指标
    pending_messages: int = Field(default=0, description="待发送消息数")
    buffer_full_events: int = Field(default=0, description="缓冲区满事件数")
    
    def get_error_rate(self) -> float:
        """
        计算错误率
        
        Returns:
            错误率（0-1）
        """
        total_attempts = self.messages_sent + self.errors_count
        if total_attempts == 0:
            return 0.0
        return self.errors_count / total_attempts


class ConsumerMetrics(BaseModel):
    """消费者指标"""
    
    # 基础指标
    messages_consumed: int = Field(default=0, description="消费消息数")
    bytes_consumed: int = Field(default=0, description="消费字节数")
    processing_errors: int = Field(default=0, description="处理错误数")
    
    # 性能指标
    avg_processing_time_ms: Optional[float] = Field(None, description="平均处理时间（毫秒）")
    throughput_msg_per_sec: Optional[float] = Field(None, description="吞吐量（消息/秒）")
    
    # 延迟指标
    current_lag: int = Field(default=0, description="当前延迟")
    max_lag: int = Field(default=0, description="最大延迟")
    
    # 提交指标
    commits_total: int = Field(default=0, description="提交总数")
    commit_failures: int = Field(default=0, description="提交失败数")
    
    def get_processing_error_rate(self) -> float:
        """
        计算处理错误率
        
        Returns:
            处理错误率（0-1）
        """
        total_processed = self.messages_consumed
        if total_processed == 0:
            return 0.0
        return self.processing_errors / total_processed
    
    def is_lagging(self, threshold: int = 100) -> bool:
        """
        判断是否存在延迟
        
        Args:
            threshold: 延迟阈值
            
        Returns:
            是否存在延迟
        """
        return self.current_lag > threshold


class KafkaClusterMetrics(BaseModel):
    """Kafka集群指标"""
    
    # 集群信息
    cluster_id: str = Field(..., description="集群ID")
    broker_count: int = Field(..., description="Broker数量")
    topic_count: int = Field(..., description="主题数量")
    partition_count: int = Field(..., description="分区总数")
    
    # 性能指标
    total_produce_requests: int = Field(default=0, description="生产请求总数")
    total_fetch_requests: int = Field(default=0, description="消费请求总数")
    
    # 错误指标
    produce_errors: int = Field(default=0, description="生产错误数")
    fetch_errors: int = Field(default=0, description="消费错误数")
    
    # 网络指标
    network_bytes_in: int = Field(default=0, description="网络输入字节数")
    network_bytes_out: int = Field(default=0, description="网络输出字节数")
    
    def get_overall_error_rate(self) -> float:
        """
        计算整体错误率
        
        Returns:
            整体错误率（0-1）
        """
        total_requests = self.total_produce_requests + self.total_fetch_requests
        total_errors = self.produce_errors + self.fetch_errors
        
        if total_requests == 0:
            return 0.0
        return total_errors / total_requests


class KafkaHealthCheck(BaseModel):
    """Kafka健康检查"""
    
    # 基础状态
    is_healthy: bool = Field(..., description="是否健康")
    check_timestamp: datetime = Field(default_factory=datetime.utcnow, description="检查时间")
    
    # 连接状态
    broker_connectivity: Dict[str, bool] = Field(default_factory=dict, description="Broker连接状态")
    
    # 主题状态
    topic_availability: Dict[str, bool] = Field(default_factory=dict, description="主题可用性")
    
    # 性能状态
    produce_latency_ms: Optional[float] = Field(None, description="生产延迟（毫秒）")
    consume_latency_ms: Optional[float] = Field(None, description="消费延迟（毫秒）")
    
    # 错误信息
    errors: List[str] = Field(default_factory=list, description="错误列表")
    warnings: List[str] = Field(default_factory=list, description="警告列表")
    
    def add_error(self, error: str) -> None:
        """添加错误"""
        self.errors.append(error)
        self.is_healthy = False
    
    def add_warning(self, warning: str) -> None:
        """添加警告"""
        self.warnings.append(warning)
    
    def get_health_score(self) -> float:
        """
        计算健康评分（0-100）
        
        Returns:
            健康评分
        """
        if not self.is_healthy:
            return 0.0
        
        score = 100.0
        
        # 错误扣分
        score -= len(self.errors) * 20
        
        # 警告扣分
        score -= len(self.warnings) * 5
        
        # 连接问题扣分
        disconnected_brokers = sum(1 for connected in self.broker_connectivity.values() if not connected)
        score -= disconnected_brokers * 15
        
        # 主题不可用扣分
        unavailable_topics = sum(1 for available in self.topic_availability.values() if not available)
        score -= unavailable_topics * 10
        
        # 延迟扣分
        if self.produce_latency_ms and self.produce_latency_ms > 100:
            score -= min(20, (self.produce_latency_ms - 100) / 10)
        
        if self.consume_latency_ms and self.consume_latency_ms > 100:
            score -= min(20, (self.consume_latency_ms - 100) / 10)
        
        return max(0.0, score)