"""
""""""
MSS智能安全运营Agent - 告警数据模型
定义清洗后告警数据的标准结构
"""

from typing import Optional, Dict, Any, List
from datetime import datetime
from enum import Enum
from pydantic import BaseModel, Field, validator
import ipaddress


class SeverityLevel(str, Enum):
    """告警严重程度枚举"""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ProtocolType(str, Enum):
    """网络协议类型枚举"""
    TCP = "TCP"
    UDP = "UDP"
    ICMP = "ICMP"
    HTTP = "HTTP"
    HTTPS = "HTTPS"
    DNS = "DNS"
    UNKNOWN = "unknown"


class EventType(str, Enum):
    """事件类型枚举"""
    WEB_SHELL_ATTEMPT = "web_shell_attempt"
    SQL_INJECTION = "sql_injection"
    XSS_ATTACK = "xss_attack"
    COMMAND_INJECTION = "command_injection"
    PATH_TRAVERSAL = "path_traversal"
    MALWARE_DETECTED = "malware_detected"
    SUSPICIOUS_TRAFFIC = "suspicious_traffic"
    BRUTE_FORCE = "brute_force_attack"
    DDoS_ATTACK = "ddos_attack"
    DATA_EXFILTRATION = "data_exfiltration"
    UNKNOWN = "unknown"


class AlertMetadata(BaseModel):
    """告警元数据"""
    sensor_id: str = Field(..., description="传感器ID")
    region: str = Field(..., description="地理区域")
    detection_engine: str = Field(..., description="检测引擎")
    original_source: str = Field(default="apt-monitoring-system", description="原始数据源")
    cleaned_at: Optional[datetime] = Field(None, description="清洗时间")
    cleaning_rule_version: Optional[str] = Field(None, description="清洗规则版本")
    raw_alert_size: Optional[int] = Field(None, description="原始告警大小（字节）")


class KafkaMetadata(BaseModel):
    """Kafka元数据"""
    topic: str = Field(..., description="当前主题")
    partition: Optional[int] = Field(None, description="分区")
    offset: Optional[int] = Field(None, description="偏移量")
    original_topic: Optional[str] = Field(None, description="原始主题")
    original_partition: Optional[int] = Field(None, description="原始分区")
    original_offset: Optional[int] = Field(None, description="原始偏移量")


class SecurityAlert(BaseModel):
    """安全告警主数据模型"""
    
    # 基础信息
    alert_id: str = Field(..., description="告警唯一标识")
    timestamp: datetime = Field(..., description="告警时间戳")
    
    # 网络信息
    source_ip: str = Field(..., description="源IP地址")
    destination_ip: str = Field(..., description="目标IP地址")
    source_port: Optional[int] = Field(None, ge=1, le=65535, description="源端口")
    destination_port: Optional[int] = Field(None, ge=1, le=65535, description="目标端口")
    protocol: ProtocolType = Field(default=ProtocolType.UNKNOWN, description="网络协议")
    
    # 告警属性
    severity: SeverityLevel = Field(..., description="严重程度")
    event_type: EventType = Field(..., description="事件类型")
    description: str = Field(..., description="告警描述")
    
    # 数据内容
    pcap_url: Optional[str] = Field(None, description="PCAP文件URL")
    payload_sample: Optional[str] = Field(None, description="载荷样本")
    
    # 元数据
    metadata: AlertMetadata = Field(..., description="告警元数据")
    kafka_metadata: Optional[KafkaMetadata] = Field(None, description="Kafka元数据")
    
    # 扩展信息
    mysql_id: Optional[int] = Field(None, description="MySQL记录ID")
    processing_status: Optional[str] = Field(default="pending", description="处理状态")
    
    @validator('source_ip', 'destination_ip')
    def validate_ip_address(cls, v):
        """验证IP地址格式"""
        try:
            ipaddress.ip_address(v)
        except ValueError:
            raise ValueError(f'无效的IP地址: {v}')
        return v
    
    @validator('pcap_url')
    def validate_pcap_url(cls, v):
        """验证PCAP URL格式"""
        if v and not (v.startswith('http://') or v.startswith('https://')):
            raise ValueError('PCAP URL必须以http://或https://开头')
        return v
    
    @validator('payload_sample')
    def validate_payload_sample(cls, v):
        """验证载荷样本长度"""
        if v and len(v) > 10000:  # 限制载荷样本大小
            return v[:10000] + "... [truncated]"
        return v
    
    class Config:
        json_encoders = {
            datetime: lambda v: v.isoformat()
        }
        schema_extra = {
            "example": {
                "alert_id": "ALERT-2025-0405-001",
                "timestamp": "2025-04-05T10:23:45Z",
                "source_ip": "192.168.10.100",
                "destination_ip": "10.0.5.20",
                "source_port": 50432,
                "destination_port": 80,
                "protocol": "TCP",
                "severity": "high",
                "event_type": "web_shell_attempt",
                "description": "Suspicious POST request to /upload.php",
                "pcap_url": "https://internal-storage/pcaps/ALERT-2025-0405-001.pcap",
                "payload_sample": "POST /upload.php ... <?php system($_GET['cmd']); ?>",
                "metadata": {
                    "sensor_id": "IDS-007",
                    "region": "CN-BJ",
                    "detection_engine": "Suricata",
                    "original_source": "apt-monitoring-system",
                    "cleaned_at": "2025-04-05T10:24:01Z",
                    "cleaning_rule_version": "2.3.1"
                },
                "kafka_metadata": {
                    "topic": "cleaned-security-alerts",
                    "partition": 1,
                    "offset": 123456,
                    "original_topic": "raw-security-alerts",
                    "original_offset": 789012
                }
            }
        }
    
    def get_risk_score(self) -> float:
        """
        计算风险评分（0-100）
        
        Returns:
            风险评分
        """
        base_score = 0.0
        
        # 严重程度权重
        severity_weights = {
            SeverityLevel.LOW: 20,
            SeverityLevel.MEDIUM: 40,
            SeverityLevel.HIGH: 70,
            SeverityLevel.CRITICAL: 90
        }
        base_score += severity_weights.get(self.severity, 30)
        
        # 事件类型权重
        high_risk_events = {
            EventType.WEB_SHELL_ATTEMPT,
            EventType.COMMAND_INJECTION,
            EventType.MALWARE_DETECTED,
            EventType.DATA_EXFILTRATION
        }
        if self.event_type in high_risk_events:
            base_score += 15
        
        # 敏感端口加权
        sensitive_ports = {22, 23, 80, 443, 3389, 1433, 3306}
        if self.destination_port in sensitive_ports:
            base_score += 10
        
        return min(base_score, 100.0)
    
    def is_internal_ip(self, ip: str) -> bool:
        """
        判断是否为内网IP
        
        Args:
            ip: IP地址
            
        Returns:
            是否为内网IP
        """
        try:
            ip_obj = ipaddress.ip_address(ip)
            return ip_obj.is_private
        except ValueError:
            return False
    
    def is_critical_asset_targeted(self) -> bool:
        """
        判断是否针对关键资产
        基于目标IP和端口判断
        
        Returns:
            是否针对关键资产
        """
        # 关键端口列表
        critical_ports = {22, 23, 80, 443, 3389, 1433, 3306, 5432, 27017}
        
        # 内网且关键端口
        if self.is_internal_ip(self.destination_ip) and self.destination_port in critical_ports:
            return True
        
        return False
    
    def get_attack_vector(self) -> str:
        """
        获取攻击向量描述
        
        Returns:
            攻击向量描述
        """
        vectors = []
        
        # 基于事件类型
        if self.event_type == EventType.WEB_SHELL_ATTEMPT:
            vectors.append("Web应用攻击")
        elif self.event_type == EventType.SQL_INJECTION:
            vectors.append("SQL注入攻击")
        elif self.event_type == EventType.COMMAND_INJECTION:
            vectors.append("命令注入攻击")
        elif self.event_type == EventType.BRUTE_FORCE:
            vectors.append("暴力破解攻击")
        
        # 基于协议和端口
        if self.protocol in [ProtocolType.HTTP, ProtocolType.HTTPS]:
            vectors.append("Web服务攻击")
        elif self.destination_port == 22:
            vectors.append("SSH服务攻击")
        elif self.destination_port == 3389:
            vectors.append("RDP服务攻击")
        
        return " + ".join(vectors) if vectors else "未知攻击向量"


class AlertProcessingContext(BaseModel):
    """告警处理上下文"""
    
    alert: SecurityAlert = Field(..., description="告警数据")
    
    # 处理时间信息
    received_at: datetime = Field(default_factory=datetime.utcnow, description="接收时间")
    processing_started_at: Optional[datetime] = Field(None, description="处理开始时间")
    processing_completed_at: Optional[datetime] = Field(None, description="处理完成时间")
    
    # 处理状态
    current_stage: str = Field(default="received", description="当前处理阶段")
    stages_completed: List[str] = Field(default_factory=list, description="已完成阶段")
    
    # 分析结果
    threat_intel_results: Optional[Dict[str, Any]] = Field(None, description="威胁情报结果")
    asset_context: Optional[Dict[str, Any]] = Field(None, description="资产上下文")
    pcap_analysis_results: Optional[Dict[str, Any]] = Field(None, description="PCAP分析结果")
    
    # 决策信息
    final_decision: Optional[str] = Field(None, description="最终决策")
    decision_reason: Optional[str] = Field(None, description="决策原因")
    confidence_score: Optional[float] = Field(None, ge=0, le=1, description="置信度")
    
    # 执行结果
    actions_taken: List[Dict[str, Any]] = Field(default_factory=list, description="已执行操作")
    
    def get_processing_duration(self) -> Optional[float]:
        """
        获取处理耗时（秒）
        
        Returns:
            处理耗时或None
        """
        if self.processing_started_at and self.processing_completed_at:
            return (self.processing_completed_at - self.processing_started_at).total_seconds()
        return None
    
    def add_stage(self, stage_name: str) -> None:
        """
        添加处理阶段
        
        Args:
            stage_name: 阶段名称
        """
        if stage_name not in self.stages_completed:
            self.stages_completed.append(stage_name)
        self.current_stage = stage_name
    
    def set_decision(self, decision: str, reason: str, confidence: float) -> None:
        """
        设置决策结果
        
        Args:
            decision: 决策结果
            reason: 决策原因
            confidence: 置信度
        """
        self.final_decision = decision
        self.decision_reason = reason
        self.confidence_score = confidence
    
    def add_action(self, action_type: str, target: str, result: str, 
                  execution_time: float = None) -> None:
        """
        添加执行操作记录
        
        Args:
            action_type: 操作类型
            target: 操作目标
            result: 操作结果
            execution_time: 执行时间
        """
        action = {
            "type": action_type,
            "target": target,
            "result": result,
            "timestamp": datetime.utcnow().isoformat()
        }
        
        if execution_time is not None:
            action["execution_time"] = execution_time
        
        self.actions_taken.append(action)