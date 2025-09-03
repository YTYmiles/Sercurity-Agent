"""
MSS智能安全运营Agent - 核心安全分析Agent
基于LangChain实现的智能安全告警分析和处置Agent
"""

import logging
import asyncio
from typing import Dict, Any, Optional, List
from datetime import datetime

from langchain.agents import create_tool_calling_agent, AgentExecutor
from langchain_openai import ChatOpenAI
from langchain_core.messages import HumanMessage, SystemMessage

from app.core.config import settings
from app.tools import tools
from app.agents.prompts import (
    SECURITY_AGENT_PROMPT, 
    QUICK_ANALYSIS_PROMPT,
    REPORT_GENERATION_PROMPT,
    ERROR_HANDLING_PROMPT
)
from app.models.alert import SecurityAlert
from app.models.report import (
    DecisionType, 
    ConfidenceLevel, 
    AlertReport,
    ProcessingStep,
    ExecutedAction,
    ActionType,
    ActionStatus
)
from app.core.logger import alert_logger


logger = logging.getLogger(__name__)


class SecurityAgent:
    """安全分析Agent"""
    
    def __init__(self):
        """初始化Agent"""
        # 初始化DeepSeek模型（兼容OpenAI接口）
        self.llm = ChatOpenAI(
            api_key=settings.deepseek.api_key,
            base_url=settings.deepseek.api_base,
            model=settings.deepseek.model_name,
            max_tokens=settings.deepseek.max_tokens,
            temperature=settings.deepseek.temperature,
            timeout=settings.deepseek.timeout
        )
        
        # 创建工具调用Agent
        self.agent = create_tool_calling_agent(
            llm=self.llm,
            tools=tools,
            prompt=SECURITY_AGENT_PROMPT
        )
        
        # 创建Agent执行器
        self.agent_executor = AgentExecutor(
            agent=self.agent,
            tools=tools,
            verbose=True,
            max_iterations=15,  # 防止无限循环
            handle_parsing_errors=True,
            return_intermediate_steps=True
        )
        
        # 快速分析Agent（用于高优先级告警）
        self.quick_agent = create_tool_calling_agent(
            llm=self.llm,
            tools=tools,
            prompt=QUICK_ANALYSIS_PROMPT
        )
        
        self.quick_executor = AgentExecutor(
            agent=self.quick_agent,
            tools=tools,
            verbose=True,
            max_iterations=5,  # 快速分析限制迭代次数
            handle_parsing_errors=True,
            return_intermediate_steps=True
        )
        
        logger.info("安全分析Agent初始化完成")
    
    async def analyze_alert(self, alert: SecurityAlert, 
                          quick_mode: bool = False) -> Dict[str, Any]:
        """
        分析安全告警
        
        Args:
            alert: 安全告警数据
            quick_mode: 是否使用快速分析模式
            
        Returns:
            分析结果字典
        """
        start_time = datetime.utcnow()
        alert_logger.log_processing_start(alert.alert_id)
        
        try:
            # 构建输入数据
            input_data = self._prepare_agent_input(alert)
            
            # 选择分析模式
            if quick_mode or alert.severity.value in ['critical', 'high']:
                logger.info(f"使用快速分析模式处理告警: {alert.alert_id}")
                result = await self._quick_analysis(input_data)
            else:
                logger.info(f"使用详细分析模式处理告警: {alert.alert_id}")
                result = await self._detailed_analysis(input_data)
            
            # 处理分析结果
            processed_result = await self._process_analysis_result(
                alert, result, start_time
            )
            
            processing_time = (datetime.utcnow() - start_time).total_seconds()
            alert_logger.log_processing_complete(
                alert.alert_id, 
                processed_result.get('decision', 'unknown'),
                processing_time
            )
            
            return processed_result
            
        except Exception as e:
            processing_time = (datetime.utcnow() - start_time).total_seconds()
            error_msg = str(e)
            
            alert_logger.log_processing_error(
                alert.alert_id, 
                error_msg, 
                processing_time
            )
            
            # 返回错误处理结果
            return await self._handle_analysis_error(alert, error_msg, start_time)
    
    async def _quick_analysis(self, input_data: Dict[str, Any]) -> Dict[str, Any]:
        """快速分析模式"""
        try:
            result = await self.quick_executor.ainvoke(input_data)
            return result
        except Exception as e:
            logger.error(f"快速分析失败: {e}")
            # 回退到详细分析
            logger.info("回退到详细分析模式")
            return await self._detailed_analysis(input_data)
    
    async def _detailed_analysis(self, input_data: Dict[str, Any]) -> Dict[str, Any]:
        """详细分析模式"""
        result = await self.agent_executor.ainvoke(input_data)
        return result
    
    def _prepare_agent_input(self, alert: SecurityAlert) -> Dict[str, Any]:
        """准备Agent输入数据"""
        return {
            "alert_id": alert.alert_id,
            "timestamp": alert.timestamp.isoformat(),
            "source_ip": alert.source_ip,
            "destination_ip": alert.destination_ip,
            "source_port": alert.source_port or "N/A",
            "destination_port": alert.destination_port or "N/A",
            "protocol": alert.protocol.value,
            "severity": alert.severity.value,
            "event_type": alert.event_type.value,
            "description": alert.description,
            "payload_sample": alert.payload_sample or "N/A",
            "pcap_url": alert.pcap_url or "N/A",
            "sensor_id": alert.metadata.sensor_id,
            "detection_engine": alert.metadata.detection_engine,
            "region": alert.metadata.region
        }
    
    async def _process_analysis_result(self, alert: SecurityAlert, 
                                     agent_result: Dict[str, Any],
                                     start_time: datetime) -> Dict[str, Any]:
        """处理Agent分析结果"""
        output = agent_result.get("output", "")
        intermediate_steps = agent_result.get("intermediate_steps", [])
        
        # 解析决策结果
        decision = self._extract_decision(output)
        confidence = self._extract_confidence(output)
        reason = self._extract_reason(output)
        
        # 提取工具调用结果
        tool_results = self._extract_tool_results(intermediate_steps)
        
        # 执行处置操作
        actions_taken = []
        if decision == DecisionType.BLOCKED:
            action_result = await self._execute_blocking_action(
                alert, reason, confidence
            )
            if action_result:
                actions_taken.append(action_result)
        
        processing_time = (datetime.utcnow() - start_time).total_seconds()
        
        return {
            'decision': decision,
            'confidence': confidence,
            'reason': reason,
            'tool_results': tool_results,
            'actions_taken': actions_taken,
            'raw_output': output,
            'intermediate_steps': intermediate_steps,
            'processing_time_seconds': processing_time,
            'agent_response_time_ms': processing_time * 1000
        }
    
    def _extract_decision(self, output: str) -> DecisionType:
        """从Agent输出中提取决策结果"""
        output_lower = output.lower()
        
        if any(keyword in output_lower for keyword in ['blocked', '封禁', '阻断', 'block']):
            return DecisionType.BLOCKED
        elif any(keyword in output_lower for keyword in ['false_positive', '误报', 'false positive']):
            return DecisionType.FALSE_POSITIVE
        elif any(keyword in output_lower for keyword in ['manual_review', '人工复核', 'manual review']):
            return DecisionType.MANUAL_REVIEW
        else:
            # 默认为人工复核
            return DecisionType.MANUAL_REVIEW
    
    def _extract_confidence(self, output: str) -> float:
        """从Agent输出中提取置信度"""
        import re
        
        # 匹配置信度模式
        patterns = [
            r'置信度[：:]?\s*([0-9.]+)',
            r'confidence[：:]?\s*([0-9.]+)',
            r'可信度[：:]?\s*([0-9.]+)'
        ]
        
        for pattern in patterns:
            match = re.search(pattern, output, re.IGNORECASE)
            if match:
                try:
                    confidence = float(match.group(1))
                    # 如果是百分比形式，转换为0-1
                    if confidence > 1:
                        confidence = confidence / 100
                    return min(max(confidence, 0.0), 1.0)
                except ValueError:
                    continue
        
        # 默认中等置信度
        return 0.5
    
    def _extract_reason(self, output: str) -> str:
        """从Agent输出中提取决策原因"""
        # 尝试提取决策依据部分
        lines = output.split('\n')
        reason_lines = []
        
        in_reason_section = False
        for line in lines:
            line = line.strip()
            if any(keyword in line.lower() for keyword in 
                   ['原因', 'reason', '依据', '理由', '分析']):
                in_reason_section = True
                if ':' in line or '：' in line:
                    reason_lines.append(line.split(':', 1)[-1].split('：', 1)[-1].strip())
            elif in_reason_section and line:
                if line.startswith('**') or line.startswith('##'):
                    break
                reason_lines.append(line)
        
        if reason_lines:
            return ' '.join(reason_lines)
        
        # 如果没有找到特定原因，返回摘要
        return output[:500] + "..." if len(output) > 500 else output
    
    def _extract_tool_results(self, intermediate_steps: List) -> Dict[str, Any]:
        """提取工具调用结果"""
        tool_results = {}
        
        for step in intermediate_steps:
            if len(step) >= 2:
                action = step[0]
                observation = step[1]
                
                tool_name = getattr(action, 'tool', 'unknown')
                tool_input = getattr(action, 'tool_input', {})
                
                tool_results[tool_name] = {
                    'input': tool_input,
                    'output': observation,
                    'success': 'error' not in str(observation).lower()
                }
        
        return tool_results
    
    async def _execute_blocking_action(self, alert: SecurityAlert, 
                                     reason: str, confidence: float) -> Optional[ExecutedAction]:
        """执行IP封禁操作"""
        try:
            # 确定封禁时长（基于严重程度和置信度）
            duration_hours = self._calculate_block_duration(alert.severity.value, confidence)
            
            # 导入防火墙工具
            from app.tools.firewall_controller import firewall_controller
            
            # 执行封禁
            block_result = firewall_controller.block_ip(
                ip=alert.source_ip,
                duration_seconds=duration_hours * 3600,
                reason=f"Alert {alert.alert_id}: {reason}"
            )
            
            # 记录操作日志
            alert_logger.log_firewall_action(
                alert_id=alert.alert_id,
                action="block",
                target_ip=alert.source_ip,
                success=block_result.is_successful(),
                response_time=block_result.execution_time_ms
            )
            
            return block_result
            
        except Exception as e:
            logger.error(f"执行封禁操作失败: {alert.alert_id}, {e}")
            
            # 创建失败的操作记录
            return ExecutedAction(
                action_id=f"BLOCK_FAILED_{alert.alert_id}",
                action_type=ActionType.IP_BLOCK,
                target=alert.source_ip,
                status=ActionStatus.FAILED,
                result=f"封禁操作失败: {str(e)}",
                error_message=str(e)
            )
    
    def _calculate_block_duration(self, severity: str, confidence: float) -> int:
        """计算封禁时长（小时）"""
        base_duration = {
            'critical': 24,
            'high': 8,
            'medium': 4,
            'low': 1
        }
        
        duration = base_duration.get(severity, 1)
        
        # 基于置信度调整
        if confidence >= 0.9:
            duration = int(duration * 1.5)
        elif confidence < 0.6:
            duration = max(1, int(duration * 0.5))
        
        return duration
    
    async def _handle_analysis_error(self, alert: SecurityAlert, 
                                   error_msg: str, start_time: datetime) -> Dict[str, Any]:
        """处理分析错误"""
        logger.error(f"分析告警失败: {alert.alert_id}, 错误: {error_msg}")
        
        # 基于有限信息进行保守决策
        conservative_decision = DecisionType.MANUAL_REVIEW
        
        # 如果是高危告警且源IP明显异常，考虑保护性封禁
        if alert.severity.value in ['critical', 'high']:
            # 简单检查源IP是否为内网IP
            import ipaddress
            try:
                ip_obj = ipaddress.ip_address(alert.source_ip)
                if not ip_obj.is_private:  # 外网IP攻击内网资产
                    conservative_decision = DecisionType.BLOCKED
            except ValueError:
                pass
        
        processing_time = (datetime.utcnow() - start_time).total_seconds()
        
        return {
            'decision': conservative_decision,
            'confidence': 0.3,  # 低置信度
            'reason': f"分析过程中出现错误，基于保守策略做出决策。错误信息: {error_msg}",
            'tool_results': {},
            'actions_taken': [],
            'error': error_msg,
            'processing_time_seconds': processing_time,
            'fallback_decision': True
        }
    
    async def generate_report(self, alert: SecurityAlert, 
                            analysis_result: Dict[str, Any]) -> AlertReport:
        """生成详细的处置报告"""
        try:
            # 创建报告ID
            report_id = f"RPT-{alert.alert_id}-{int(datetime.utcnow().timestamp())}"
            
            # 确定置信度级别
            confidence_score = analysis_result.get('confidence', 0.5)
            confidence_level = self._determine_confidence_level(confidence_score)
            
            # 创建报告
            report = AlertReport(
                report_id=report_id,
                alert_id=alert.alert_id,
                decision=analysis_result.get('decision', DecisionType.MANUAL_REVIEW),
                decision_reason=analysis_result.get('reason', ''),
                confidence_level=confidence_level,
                confidence_score=confidence_score,
                processing_started_at=datetime.utcnow() - timedelta(
                    seconds=analysis_result.get('processing_time_seconds', 0)
                ),
                agent_response_time_ms=analysis_result.get('agent_response_time_ms', 0)
            )
            
            # 添加工具调用结果
            tool_results = analysis_result.get('tool_results', {})
            for tool_name, tool_result in tool_results.items():
                step = report.add_processing_step(f"执行工具: {tool_name}")
                step.complete(
                    result=tool_result.get('output'),
                    error=None if tool_result.get('success') else "工具执行失败"
                )
            
            # 添加执行操作
            actions_taken = analysis_result.get('actions_taken', [])
            for action in actions_taken:
                report.add_action(action)
            
            # 完成处理
            report.complete_processing()
            
            # 计算决策质量评分
            report.calculate_decision_quality()
            
            logger.info(f"生成处置报告: {report_id}")
            
            return report
            
        except Exception as e:
            logger.error(f"生成报告失败: {alert.alert_id}, 错误: {e}")
            raise
    
    def _determine_confidence_level(self, confidence_score: float) -> ConfidenceLevel:
        """确定置信度级别"""
        if confidence_score >= 0.8:
            return ConfidenceLevel.VERY_HIGH
        elif confidence_score >= 0.6:
            return ConfidenceLevel.HIGH
        elif confidence_score >= 0.4:
            return ConfidenceLevel.MEDIUM
        elif confidence_score >= 0.2:
            return ConfidenceLevel.LOW
        else:
            return ConfidenceLevel.VERY_LOW


# 全局安全Agent实例
security_agent = SecurityAgent()


async def run_security_agent(alert_data: Dict[str, Any]) -> Dict[str, Any]:
    """
    运行安全Agent处理告警的主入口函数
    
    Args:
        alert_data: 从Kafka获取的告警数据
        
    Returns:
        分析和处置结果
    """
    try:
        # 转换为SecurityAlert对象
        alert = SecurityAlert(**alert_data)
        
        # 分析告警
        analysis_result = await security_agent.analyze_alert(alert)
        
        # 生成报告
        report = await security_agent.generate_report(alert, analysis_result)
        
        return {
            'alert_id': alert.alert_id,
            'analysis_result': analysis_result,
            'report': report.dict(),
            'processing_completed': True,
            'timestamp': datetime.utcnow().isoformat()
        }
        
    except Exception as e:
        logger.error(f"运行安全Agent失败: {e}")
        return {
            'alert_id': alert_data.get('alert_id', 'unknown'),
            'error': str(e),
            'processing_completed': False,
            'timestamp': datetime.utcnow().isoformat()
        }