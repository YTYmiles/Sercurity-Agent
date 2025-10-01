"""
""""""
MSS智能安全运营Agent - 处置报告数据模型
定义告警处置报告的标准结构
"""

from typing import Optional, Dict, Any, List
from datetime import datetime
from enum import Enum
from pydantic import BaseModel, Field, validator


class DecisionType(str, Enum):
    """决策类型枚举"""
    BLOCKED = "blocked"               # 已封禁
    FALSE_POSITIVE = "false_positive" # 误报
    MANUAL_REVIEW = "manual_review"   # 人工复核
    IGNORED = "ignored"               # 忽略
    ESCALATED = "escalated"           # 升级


class ActionType(str, Enum):
    """处置操作类型枚举"""
    IP_BLOCK = "ip_block"             # IP封禁
    PORT_BLOCK = "port_block"         # 端口封禁
    HOST_ISOLATION = "host_isolation" # 主机隔离
    TRAFFIC_REDIRECT = "traffic_redirect" # 流量重定向
    ALERT_SUPPRESS = "alert_suppress" # 告警抑制
    NOTIFICATION = "notification"     # 通知发送


class ActionStatus(str, Enum):
    """操作状态枚举"""
    SUCCESS = "success"       # 成功
    FAILED = "failed"         # 失败
    PENDING = "pending"       # 等待执行
    TIMEOUT = "timeout"       # 超时
    CANCELLED = "cancelled"   # 已取消


class ConfidenceLevel(str, Enum):
    """置信度级别枚举"""
    VERY_LOW = "very_low"     # 非常低 (0-0.2)
    LOW = "low"               # 低 (0.2-0.4)
    MEDIUM = "medium"         # 中等 (0.4-0.6)
    HIGH = "high"             # 高 (0.6-0.8)
    VERY_HIGH = "very_high"   # 非常高 (0.8-1.0)


class ThreatIntelResult(BaseModel):
    """威胁情报查询结果"""
    
    source: str = Field(..., description="情报源名称")
    query_type: str = Field(..., description="查询类型（IP/Domain/Hash等）")
    query_value: str = Field(..., description="查询值")
    
    # 查询结果
    is_malicious: bool = Field(..., description="是否恶意")
    threat_types: List[str] = Field(default_factory=list, description="威胁类型列表")
    confidence_score: float = Field(ge=0, le=1, description="置信度评分")
    
    # 详细信息
    first_seen: Optional[datetime] = Field(None, description="首次发现时间")
    last_seen: Optional[datetime] = Field(None, description="最后发现时间")
    reputation_score: Optional[int] = Field(None, description="声誉评分")
    
    # 扩展信息
    details: Dict[str, Any] = Field(default_factory=dict, description="详细信息")
    raw_response: Optional[Dict[str, Any]] = Field(None, description="原始响应")
    
    # 查询元数据
    query_timestamp: datetime = Field(default_factory=datetime.utcnow, description="查询时间")
    response_time_ms: Optional[float] = Field(None, description="响应时间（毫秒）")


class AssetContextResult(BaseModel):
    """资产上下文查询结果"""
    
    # 资产基础信息
    asset_id: str = Field(..., description="资产ID")
    ip_address: str = Field(..., description="IP地址")
    hostname: Optional[str] = Field(None, description="主机名")
    
    # 资产属性
    asset_type: str = Field(..., description="资产类型")
    business_unit: Optional[str] = Field(None, description="业务单元")
    criticality_level: str = Field(default="medium", description="重要性级别")
    
    # 技术信息
    operating_system: Optional[str] = Field(None, description="操作系统")
    installed_software: List[str] = Field(default_factory=list, description="已安装软件")
    open_ports: List[int] = Field(default_factory=list, description="开放端口")
    
    # 网络信息
    network_segment: Optional[str] = Field(None, description="网络段")
    vlan_id: Optional[int] = Field(None, description="VLAN ID")
    
    # 管理信息
    owner: Optional[str] = Field(None, description="资产负责人")
    department: Optional[str] = Field(None, description="所属部门")
    location: Optional[str] = Field(None, description="物理位置")
    
    # 扩展信息
    tags: List[str] = Field(default_factory=list, description="资产标签")
    custom_attributes: Dict[str, Any] = Field(default_factory=dict, description="自定义属性")
    
    # 查询元数据
    last_updated: Optional[datetime] = Field(None, description="最后更新时间")
    query_timestamp: datetime = Field(default_factory=datetime.utcnow, description="查询时间")
    
    def is_critical_asset(self) -> bool:
        """判断是否为关键资产"""
        return self.criticality_level.lower() in ["critical", "high"]
    
    def has_sensitive_services(self) -> bool:
        """判断是否运行敏感服务"""
        sensitive_ports = {22, 23, 80, 443, 3389, 1433, 3306, 5432, 27017}
        return bool(set(self.open_ports) & sensitive_ports)


class PCAPAnalysisResult(BaseModel):
    """PCAP分析结果"""
    
    # 基础统计
    total_packets: int = Field(..., description="数据包总数")
    suspicious_packets: int = Field(default=0, description="可疑数据包数")
    analysis_duration_ms: Optional[float] = Field(None, description="分析耗时（毫秒）")
    
    # 发现列表
    findings: List[Dict[str, Any]] = Field(default_factory=list, description="发现列表")
    
    # 流量统计
    protocol_stats: Dict[str, int] = Field(default_factory=dict, description="协议统计")
    port_stats: Dict[str, int] = Field(default_factory=dict, description="端口统计")
    
    # 威胁指标
    threat_indicators: List[str] = Field(default_factory=list, description="威胁指标")
    attack_patterns: List[str] = Field(default_factory=list, description="攻击模式")
    
    # 载荷分析
    payload_analysis: Dict[str, Any] = Field(default_factory=dict, description="载荷分析")
    
    # 总结信息
    summary: str = Field(default="", description="分析总结")
    risk_level: str = Field(default="low", description="风险级别")
    
    def get_threat_score(self) -> float:
        """
        计算威胁评分（0-100）
        
        Returns:
            威胁评分
        """
        if self.total_packets == 0:
            return 0.0
        
        # 基础评分：可疑包比例
        base_score = (self.suspicious_packets / self.total_packets) * 50
        
        # 威胁指标加分
        indicator_score = min(len(self.threat_indicators) * 10, 30)
        
        # 攻击模式加分
        pattern_score = min(len(self.attack_patterns) * 5, 20)
        
        return min(base_score + indicator_score + pattern_score, 100.0)


class ExecutedAction(BaseModel):
    """已执行的处置操作"""
    
    # 操作基础信息
    action_id: str = Field(..., description="操作ID")
    action_type: ActionType = Field(..., description="操作类型")
    target: str = Field(..., description="操作目标")
    
    # 执行信息
    status: ActionStatus = Field(..., description="执行状态")
    executed_at: datetime = Field(default_factory=datetime.utcnow, description="执行时间")
    execution_time_ms: Optional[float] = Field(None, description="执行耗时（毫秒）")
    
    # 结果信息
    result: str = Field(..., description="执行结果")
    error_message: Optional[str] = Field(None, description="错误信息")
    
    # 操作参数
    parameters: Dict[str, Any] = Field(default_factory=dict, description="操作参数")
    
    # 回滚信息
    rollback_action: Optional[str] = Field(None, description="回滚操作")
    can_rollback: bool = Field(default=False, description="是否可回滚")
    
    def is_successful(self) -> bool:
        """判断操作是否成功"""
        return self.status == ActionStatus.SUCCESS


class ProcessingStep(BaseModel):
    """处理步骤"""
    
    step_name: str = Field(..., description="步骤名称")
    started_at: datetime = Field(default_factory=datetime.utcnow, description="开始时间")
    completed_at: Optional[datetime] = Field(None, description="完成时间")
    status: str = Field(default="running", description="步骤状态")
    
    # 步骤结果
    result: Optional[Dict[str, Any]] = Field(None, description="步骤结果")
    error: Optional[str] = Field(None, description="错误信息")
    
    # 工具调用记录
    tool_calls: List[Dict[str, Any]] = Field(default_factory=list, description="工具调用记录")
    
    def complete(self, result: Dict[str, Any] = None, error: str = None) -> None:
        """完成步骤"""
        self.completed_at = datetime.utcnow()
        self.status = "failed" if error else "completed"
        self.result = result
        self.error = error
    
    def get_duration(self) -> Optional[float]:
        """获取步骤耗时（秒）"""
        if self.completed_at:
            return (self.completed_at - self.started_at).total_seconds()
        return None


class AlertReport(BaseModel):
    """告警处置报告主模型"""
    
    # 报告基础信息
    report_id: str = Field(..., description="报告ID")
    alert_id: str = Field(..., description="关联告警ID")
    generated_at: datetime = Field(default_factory=datetime.utcnow, description="生成时间")
    
    # 决策信息
    decision: DecisionType = Field(..., description="最终决策")
    decision_reason: str = Field(..., description="决策原因")
    confidence_level: ConfidenceLevel = Field(..., description="置信度级别")
    confidence_score: float = Field(ge=0, le=1, description="置信度评分")
    
    # 分析结果
    threat_intel_results: List[ThreatIntelResult] = Field(
        default_factory=list, 
        description="威胁情报结果"
    )
    asset_context: Optional[AssetContextResult] = Field(None, description="资产上下文")
    pcap_analysis: Optional[PCAPAnalysisResult] = Field(None, description="PCAP分析结果")
    
    # 处理过程
    processing_steps: List[ProcessingStep] = Field(
        default_factory=list, 
        description="处理步骤"
    )
    
    # 执行操作
    actions_taken: List[ExecutedAction] = Field(
        default_factory=list, 
        description="已执行操作"
    )
    
    # 时间信息
    processing_started_at: datetime = Field(..., description="处理开始时间")
    processing_completed_at: Optional[datetime] = Field(None, description="处理完成时间")
    
    # 性能指标
    total_processing_time_ms: Optional[float] = Field(None, description="总处理时间（毫秒）")
    agent_response_time_ms: Optional[float] = Field(None, description="Agent响应时间（毫秒）")
    
    # 质量评估
    decision_quality_score: Optional[float] = Field(None, ge=0, le=1, description="决策质量评分")
    
    # 附加信息
    analyst_notes: Optional[str] = Field(None, description="分析师备注")
    tags: List[str] = Field(default_factory=list, description="标签")
    
    @validator('confidence_score')
    def validate_confidence_score(cls, v, values):
        """验证置信度评分与级别的一致性"""
        if 'confidence_level' in values:
            level = values['confidence_level']
            level_ranges = {
                ConfidenceLevel.VERY_LOW: (0.0, 0.2),
                ConfidenceLevel.LOW: (0.2, 0.4),
                ConfidenceLevel.MEDIUM: (0.4, 0.6),
                ConfidenceLevel.HIGH: (0.6, 0.8),
                ConfidenceLevel.VERY_HIGH: (0.8, 1.0)
            }
            
            if level in level_ranges:
                min_score, max_score = level_ranges[level]
                if not (min_score <= v <= max_score):
                    raise ValueError(f'置信度评分{v}与级别{level}不匹配')
        
        return v
    
    def get_processing_duration(self) -> Optional[float]:
        """
        获取处理总耗时（秒）
        
        Returns:
            处理总耗时或None
        """
        if self.processing_completed_at:
            return (self.processing_completed_at - self.processing_started_at).total_seconds()
        return None
    
    def complete_processing(self) -> None:
        """标记处理完成"""
        self.processing_completed_at = datetime.utcnow()
        duration = self.get_processing_duration()
        if duration:
            self.total_processing_time_ms = duration * 1000
    
    def add_processing_step(self, step_name: str) -> ProcessingStep:
        """
        添加处理步骤
        
        Args:
            step_name: 步骤名称
            
        Returns:
            新创建的处理步骤
        """
        step = ProcessingStep(step_name=step_name)
        self.processing_steps.append(step)
        return step
    
    def add_action(self, action: ExecutedAction) -> None:
        """
        添加执行操作
        
        Args:
            action: 执行操作
        """
        self.actions_taken.append(action)
    
    def get_successful_actions(self) -> List[ExecutedAction]:
        """获取成功的操作列表"""
        return [action for action in self.actions_taken if action.is_successful()]
    
    def get_failed_actions(self) -> List[ExecutedAction]:
        """获取失败的操作列表"""
        return [action for action in self.actions_taken if action.status == ActionStatus.FAILED]
    
    def calculate_decision_quality(self) -> float:
        """
        计算决策质量评分
        
        Returns:
            决策质量评分（0-1）
        """
        score = 0.0
        
        # 基础分：置信度评分
        score += self.confidence_score * 0.4
        
        # 威胁情报支持度
        if self.threat_intel_results:
            malicious_count = sum(1 for result in self.threat_intel_results if result.is_malicious)
            intel_support = malicious_count / len(self.threat_intel_results)
            score += intel_support * 0.3
        
        # PCAP分析支持度
        if self.pcap_analysis:
            threat_score = self.pcap_analysis.get_threat_score() / 100.0
            score += threat_score * 0.2
        
        # 操作成功率
        if self.actions_taken:
            success_rate = len(self.get_successful_actions()) / len(self.actions_taken)
            score += success_rate * 0.1
        
        self.decision_quality_score = min(score, 1.0)
        return self.decision_quality_score
    
    def get_summary(self) -> Dict[str, Any]:
        """
        获取报告摘要
        
        Returns:
            报告摘要字典
        """
        return {
            "report_id": self.report_id,
            "alert_id": self.alert_id,
            "decision": self.decision,
            "confidence": {
                "level": self.confidence_level,
                "score": self.confidence_score
            },
            "processing": {
                "duration_seconds": self.get_processing_duration(),
                "steps_count": len(self.processing_steps),
                "actions_count": len(self.actions_taken),
                "successful_actions": len(self.get_successful_actions())
            },
            "analysis": {
                "threat_intel_sources": len(self.threat_intel_results),
                "has_asset_context": self.asset_context is not None,
                "has_pcap_analysis": self.pcap_analysis is not None
            },
            "quality_score": self.decision_quality_score
        }
    
    class Config:
        json_encoders = {
            datetime: lambda v: v.isoformat()
        }
        schema_extra = {
            "example": {
                "report_id": "RPT-2025-0405-001",
                "alert_id": "ALERT-2025-0405-001",
                "decision": "blocked",
                "decision_reason": "源IP被多个威胁情报源标记为恶意，且PCAP中发现Web Shell攻击载荷",
                "confidence_level": "high",
                "confidence_score": 0.85,
                "processing_started_at": "2025-04-05T10:23:50Z",
                "processing_completed_at": "2025-04-05T10:24:45Z",
                "total_processing_time_ms": 55000,
                "actions_taken": [
                    {
                        "action_id": "ACT-001",
                        "action_type": "ip_block",
                        "target": "192.168.10.100",
                        "status": "success",
                        "result": "IP已成功封禁"
                    }
                ]
            }
        }