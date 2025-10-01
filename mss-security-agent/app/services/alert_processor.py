"""
""""""
MSS智能安全运营Agent - 告警处理服务
处理从Kafka消费的告警数据，调用Agent进行分析并执行处置
"""

import asyncio
import logging
from typing import Dict, Any, Optional
from datetime import datetime
import json

from app.agents.security_agent import run_security_agent
from app.models.alert import SecurityAlert, AlertProcessingContext
from app.models.report import AlertReport
from app.core.logger import alert_logger


logger = logging.getLogger(__name__)


class AlertProcessor:
    """告警处理器"""
    
    def __init__(self):
        self.processing_semaphore = asyncio.Semaphore(5)  # 限制并发处理数量
        self.processing_stats = {
            'total_processed': 0,
            'successful': 0,
            'failed': 0,
            'blocked_ips': 0,
            'false_positives': 0,
            'manual_reviews': 0
        }
    
    async def process_alert_async(self, alert_data: Dict[str, Any]) -> Optional[AlertReport]:
        """
        异步处理告警
        
        Args:
            alert_data: 从Kafka接收的告警数据
            
        Returns:
            处置报告或None
        """
        # 使用信号量控制并发数量
        async with self.processing_semaphore:
            return await self._process_single_alert(alert_data)
    
    async def _process_single_alert(self, alert_data: Dict[str, Any]) -> Optional[AlertReport]:
        """处理单个告警"""
        alert_id = alert_data.get('alert_id', 'unknown')
        
        try:
            # 记录开始处理
            alert_logger.log_alert_received(
                alert_id=alert_id,
                source_ip=alert_data.get('source_ip', 'unknown'),
                event_type=alert_data.get('event_type', 'unknown')
            )
            
            # 创建告警对象
            alert = SecurityAlert(**alert_data)
            
            # 创建处理上下文
            context = AlertProcessingContext(alert=alert)
            context.processing_started_at = datetime.utcnow()
            context.add_stage("received")
            
            # 预处理告警
            await self._preprocess_alert(context)
            
            # 运行安全Agent分析
            context.add_stage("agent_analysis")
            agent_result = await run_security_agent(alert_data)
            
            if not agent_result.get('processing_completed', False):
                raise Exception(f"Agent处理失败: {agent_result.get('error', 'Unknown error')}")
            
            # 提取分析结果
            analysis_result = agent_result.get('analysis_result', {})
            report_data = agent_result.get('report', {})
            
            # 更新处理上下文
            context.final_decision = analysis_result.get('decision')
            context.decision_reason = analysis_result.get('reason')
            context.confidence_score = analysis_result.get('confidence')
            context.processing_completed_at = datetime.utcnow()
            context.add_stage("completed")
            
            # 创建报告对象
            report = AlertReport(**report_data)
            
            # 后处理
            await self._postprocess_alert(context, report)
            
            # 更新统计信息
            self._update_statistics(report.decision.value)
            
            # 保存报告
            await self._save_report(report)
            
            logger.info(f"告警处理完成: {alert_id}, 决策: {report.decision}")
            
            return report
            
        except Exception as e:
            error_msg = str(e)
            logger.error(f"处理告警失败: {alert_id}, 错误: {error_msg}")
            
            # 更新统计信息
            self.processing_stats['failed'] += 1
            
            # 记录错误
            alert_logger.log_processing_error(alert_id, error_msg)
            
            return None
        
        finally:
            # 总是更新处理计数
            self.processing_stats['total_processed'] += 1
    
    async def _preprocess_alert(self, context: AlertProcessingContext) -> None:
        """预处理告警"""
        try:
            alert = context.alert
            
            # 计算风险评分
            risk_score = alert.get_risk_score()
            logger.info(f"告警风险评分: {alert.alert_id}, 评分: {risk_score}")
            
            # 检查是否为重复告警
            if await self._is_duplicate_alert(alert):
                logger.warning(f"检测到重复告警: {alert.alert_id}")
                context.add_stage("duplicate_detected")
            
            # 检查IP白名单
            if await self._is_whitelisted_ip(alert.source_ip):
                logger.info(f"源IP在白名单中: {alert.source_ip}")
                context.add_stage("whitelisted")
            
            context.add_stage("preprocessing_completed")
            
        except Exception as e:
            logger.error(f"预处理告警失败: {context.alert.alert_id}, 错误: {e}")
            raise
    
    async def _postprocess_alert(self, context: AlertProcessingContext, 
                                report: AlertReport) -> None:
        """后处理告警"""
        try:
            # 发送通知（如果需要）
            if report.decision.value == "blocked":
                await self._send_blocking_notification(context.alert, report)
            elif report.decision.value == "manual_review":
                await self._send_review_notification(context.alert, report)
            
            # 更新威胁情报（如果确认为恶意）
            if report.decision.value == "blocked" and report.confidence_score > 0.8:
                await self._update_threat_intelligence(context.alert)
            
            # 记录到审计日志
            await self._log_to_audit(context, report)
            
        except Exception as e:
            logger.error(f"后处理告警失败: {context.alert.alert_id}, 错误: {e}")
            # 后处理失败不影响主流程
    
    async def _is_duplicate_alert(self, alert: SecurityAlert) -> bool:
        """检查是否为重复告警"""
        # 这里可以实现重复告警检测逻辑
        # 例如：检查最近30分钟内是否有相同源IP和事件类型的告警
        return False
    
    async def _is_whitelisted_ip(self, ip: str) -> bool:
        """检查IP是否在白名单中"""
        # 这里可以实现IP白名单检查
        # 例如：查询数据库或缓存中的白名单
        return False
    
    async def _send_blocking_notification(self, alert: SecurityAlert, 
                                        report: AlertReport) -> None:
        """发送封禁通知"""
        try:
            notification = {
                'type': 'ip_blocked',
                'alert_id': alert.alert_id,
                'source_ip': alert.source_ip,
                'blocked_at': datetime.utcnow().isoformat(),
                'reason': report.decision_reason,
                'confidence': report.confidence_score
            }
            
            # 这里可以集成邮件、短信、钉钉等通知服务
            logger.info(f"发送封禁通知: {json.dumps(notification, ensure_ascii=False)}")
            
        except Exception as e:
            logger.error(f"发送封禁通知失败: {e}")
    
    async def _send_review_notification(self, alert: SecurityAlert, 
                                      report: AlertReport) -> None:
        """发送人工复核通知"""
        try:
            notification = {
                'type': 'manual_review_required',
                'alert_id': alert.alert_id,
                'source_ip': alert.source_ip,
                'event_type': alert.event_type.value,
                'severity': alert.severity.value,
                'reason': report.decision_reason,
                'review_url': f"https://mss.corp.local/alerts/{alert.alert_id}"
            }
            
            logger.info(f"发送复核通知: {json.dumps(notification, ensure_ascii=False)}")
            
        except Exception as e:
            logger.error(f"发送复核通知失败: {e}")
    
    async def _update_threat_intelligence(self, alert: SecurityAlert) -> None:
        """更新威胁情报库"""
        try:
            # 这里可以实现向内部威胁情报库提交恶意IP
            threat_info = {
                'ip': alert.source_ip,
                'event_type': alert.event_type.value,
                'confirmed_malicious': True,
                'first_seen': alert.timestamp.isoformat(),
                'source': 'mss-agent',
                'confidence': 'high'
            }
            
            logger.info(f"更新威胁情报: {json.dumps(threat_info, ensure_ascii=False)}")
            
        except Exception as e:
            logger.error(f"更新威胁情报失败: {e}")
    
    async def _log_to_audit(self, context: AlertProcessingContext, 
                          report: AlertReport) -> None:
        """记录审计日志"""
        try:
            audit_log = {
                'timestamp': datetime.utcnow().isoformat(),
                'alert_id': context.alert.alert_id,
                'source_ip': context.alert.source_ip,
                'destination_ip': context.alert.destination_ip,
                'event_type': context.alert.event_type.value,
                'decision': report.decision.value,
                'confidence': report.confidence_score,
                'processing_time_ms': context.get_processing_duration() * 1000 if context.get_processing_duration() else None,
                'actions_taken': [action.dict() for action in report.actions_taken],
                'agent_version': '1.0.0'
            }
            
            # 这里可以写入审计日志系统
            logger.info(f"审计日志: {json.dumps(audit_log, ensure_ascii=False)}")
            
        except Exception as e:
            logger.error(f"记录审计日志失败: {e}")
    
    async def _save_report(self, report: AlertReport) -> None:
        """保存处置报告"""
        try:
            # 保存到文件系统
            await self._save_report_to_file(report)
            
            # 保存到数据库（如果配置了）
            await self._save_report_to_database(report)
            
        except Exception as e:
            logger.error(f"保存报告失败: {report.report_id}, 错误: {e}")
            raise
    
    async def _save_report_to_file(self, report: AlertReport) -> None:
        """保存报告到文件"""
        try:
            from app.core.config import settings
            import os
            
            # 确保目录存在
            reports_dir = settings.storage.reports_dir
            os.makedirs(reports_dir, exist_ok=True)
            
            # 生成文件名
            date_str = datetime.utcnow().strftime('%Y-%m-%d')
            filename = f"{report.alert_id}_{report.report_id}.json"
            file_path = os.path.join(reports_dir, date_str, filename)
            
            # 确保日期目录存在
            os.makedirs(os.path.dirname(file_path), exist_ok=True)
            
            # 写入文件
            import aiofiles
            async with aiofiles.open(file_path, 'w', encoding='utf-8') as f:
                await f.write(json.dumps(report.dict(), ensure_ascii=False, indent=2))
            
            logger.debug(f"报告已保存到文件: {file_path}")
            
        except Exception as e:
            logger.error(f"保存报告到文件失败: {e}")
            raise
    
    async def _save_report_to_database(self, report: AlertReport) -> None:
        """保存报告到数据库"""
        try:
            # 这里可以实现数据库保存逻辑
            # 例如：使用SQLAlchemy保存到MySQL
            logger.debug(f"报告已保存到数据库: {report.report_id}")
            
        except Exception as e:
            logger.error(f"保存报告到数据库失败: {e}")
            # 数据库保存失败不影响主流程
    
    def _update_statistics(self, decision: str) -> None:
        """更新处理统计信息"""
        self.processing_stats['successful'] += 1
        
        if decision == 'blocked':
            self.processing_stats['blocked_ips'] += 1
        elif decision == 'false_positive':
            self.processing_stats['false_positives'] += 1
        elif decision == 'manual_review':
            self.processing_stats['manual_reviews'] += 1
    
    def get_processing_statistics(self) -> Dict[str, Any]:
        """获取处理统计信息"""
        stats = self.processing_stats.copy()
        
        # 计算成功率
        if stats['total_processed'] > 0:
            stats['success_rate'] = stats['successful'] / stats['total_processed']
        else:
            stats['success_rate'] = 0.0
        
        # 计算各决策类型占比
        if stats['successful'] > 0:
            stats['block_rate'] = stats['blocked_ips'] / stats['successful']
            stats['false_positive_rate'] = stats['false_positives'] / stats['successful']
            stats['manual_review_rate'] = stats['manual_reviews'] / stats['successful']
        else:
            stats['block_rate'] = 0.0
            stats['false_positive_rate'] = 0.0
            stats['manual_review_rate'] = 0.0
        
        return stats


# 全局告警处理器实例
alert_processor = AlertProcessor()


async def process_alert_async(alert_data: Dict[str, Any]) -> Optional[AlertReport]:
    """
    处理告警的主入口函数
    
    Args:
        alert_data: 从Kafka接收的告警数据
        
    Returns:
        处置报告或None
    """
    return await alert_processor.process_alert_async(alert_data)


def get_processing_statistics() -> Dict[str, Any]:
    """
    获取告警处理统计信息
    
    Returns:
        处理统计信息
    """
    return alert_processor.get_processing_statistics()