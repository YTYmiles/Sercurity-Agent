"""
""""""
MSS智能安全运营Agent - 防火墙控制工具
实现IP封禁、解封等防火墙操作
"""

import logging
from typing import Dict, Any, Optional
from datetime import datetime, timedelta
import requests
from langchain_core.tools import tool

from app.core.config import settings
from app.models.report import ExecutedAction, ActionType, ActionStatus


logger = logging.getLogger(__name__)


class FirewallController:
    """防火墙控制器"""
    
    def __init__(self):
        self.api_base_url = settings.firewall.api_base_url
        self.api_key = settings.firewall.api_key
        self.username = settings.firewall.username
        self.password = settings.firewall.password
        self.timeout = settings.firewall.timeout
        self.default_block_duration = settings.firewall.default_block_duration
        
        self.session = requests.Session()
        
        # 设置认证
        if self.api_key:
            self.session.headers.update({
                'Authorization': f'Bearer {self.api_key}',
                'Content-Type': 'application/json'
            })
        elif self.username and self.password:
            self.session.auth = (self.username, self.password)
            self.session.headers.update({
                'Content-Type': 'application/json'
            })
    
    def block_ip(self, ip: str, duration_seconds: Optional[int] = None, 
                reason: str = "Malicious activity detected") -> ExecutedAction:
        """
        封禁IP地址
        
        Args:
            ip: 要封禁的IP地址
            duration_seconds: 封禁时长（秒），None表示永久封禁
            reason: 封禁原因
            
        Returns:
            执行操作结果
        """
        logger.info(f"执行IP封禁: {ip}, 时长: {duration_seconds}秒, 原因: {reason}")
        
        start_time = datetime.utcnow()
        action_id = f"BLOCK_{ip}_{int(start_time.timestamp())}"
        
        try:
            # 构建封禁请求
            if duration_seconds is None:
                duration_seconds = self.default_block_duration
            
            expiry_time = start_time + timedelta(seconds=duration_seconds)
            
            payload = {
                'action': 'block',
                'ip_address': ip,
                'duration_seconds': duration_seconds,
                'expiry_time': expiry_time.isoformat(),
                'reason': reason,
                'agent_id': 'mss-security-agent',
                'timestamp': start_time.isoformat()
            }
            
            # 发送API请求
            url = f"{self.api_base_url}/rules/block"
            response = self.session.post(
                url, 
                json=payload, 
                timeout=self.timeout
            )
            
            execution_time = (datetime.utcnow() - start_time).total_seconds() * 1000
            
            if response.status_code in [200, 201]:
                response_data = response.json()
                rule_id = response_data.get('rule_id', 'unknown')
                
                logger.info(f"IP封禁成功: {ip}, 规则ID: {rule_id}")
                
                return ExecutedAction(
                    action_id=action_id,
                    action_type=ActionType.IP_BLOCK,
                    target=ip,
                    status=ActionStatus.SUCCESS,
                    execution_time_ms=execution_time,
                    result=f"IP {ip} 已成功封禁，规则ID: {rule_id}",
                    parameters={
                        'duration_seconds': duration_seconds,
                        'expiry_time': expiry_time.isoformat(),
                        'reason': reason,
                        'rule_id': rule_id
                    },
                    rollback_action=f"unblock_ip:{ip}:{rule_id}",
                    can_rollback=True
                )
            else:
                error_msg = f"防火墙API错误: HTTP {response.status_code}"
                try:
                    error_detail = response.json().get('error', '')
                    if error_detail:
                        error_msg += f" - {error_detail}"
                except:
                    pass
                
                logger.error(f"IP封禁失败: {ip}, {error_msg}")
                
                return ExecutedAction(
                    action_id=action_id,
                    action_type=ActionType.IP_BLOCK,
                    target=ip,
                    status=ActionStatus.FAILED,
                    execution_time_ms=execution_time,
                    result=f"封禁失败: {error_msg}",
                    error_message=error_msg,
                    parameters={
                        'duration_seconds': duration_seconds,
                        'reason': reason
                    }
                )
                
        except requests.exceptions.Timeout:
            execution_time = (datetime.utcnow() - start_time).total_seconds() * 1000
            error_msg = "防火墙API请求超时"
            logger.error(f"IP封禁超时: {ip}")
            
            return ExecutedAction(
                action_id=action_id,
                action_type=ActionType.IP_BLOCK,
                target=ip,
                status=ActionStatus.TIMEOUT,
                execution_time_ms=execution_time,
                result=f"封禁超时: {error_msg}",
                error_message=error_msg,
                parameters={'duration_seconds': duration_seconds, 'reason': reason}
            )
            
        except requests.exceptions.ConnectionError:
            execution_time = (datetime.utcnow() - start_time).total_seconds() * 1000
            error_msg = "无法连接到防火墙API"
            logger.error(f"防火墙连接失败: {ip}")
            
            return ExecutedAction(
                action_id=action_id,
                action_type=ActionType.IP_BLOCK,
                target=ip,
                status=ActionStatus.FAILED,
                execution_time_ms=execution_time,
                result=f"封禁失败: {error_msg}",
                error_message=error_msg,
                parameters={'duration_seconds': duration_seconds, 'reason': reason}
            )
            
        except Exception as e:
            execution_time = (datetime.utcnow() - start_time).total_seconds() * 1000
            error_msg = f"封禁操作异常: {str(e)}"
            logger.error(f"IP封禁异常: {ip}, {error_msg}")
            
            return ExecutedAction(
                action_id=action_id,
                action_type=ActionType.IP_BLOCK,
                target=ip,
                status=ActionStatus.FAILED,
                execution_time_ms=execution_time,
                result=f"封禁失败: {error_msg}",
                error_message=error_msg,
                parameters={'duration_seconds': duration_seconds, 'reason': reason}
            )
    
    def unblock_ip(self, ip: str, rule_id: Optional[str] = None) -> ExecutedAction:
        """
        解封IP地址
        
        Args:
            ip: 要解封的IP地址
            rule_id: 规则ID（可选）
            
        Returns:
            执行操作结果
        """
        logger.info(f"执行IP解封: {ip}, 规则ID: {rule_id}")
        
        start_time = datetime.utcnow()
        action_id = f"UNBLOCK_{ip}_{int(start_time.timestamp())}"
        
        try:
            payload = {
                'action': 'unblock',
                'ip_address': ip,
                'agent_id': 'mss-security-agent',
                'timestamp': start_time.isoformat()
            }
            
            if rule_id:
                payload['rule_id'] = rule_id
            
            url = f"{self.api_base_url}/rules/unblock"
            response = self.session.post(
                url, 
                json=payload, 
                timeout=self.timeout
            )
            
            execution_time = (datetime.utcnow() - start_time).total_seconds() * 1000
            
            if response.status_code in [200, 204]:
                logger.info(f"IP解封成功: {ip}")
                
                return ExecutedAction(
                    action_id=action_id,
                    action_type=ActionType.IP_BLOCK,  # 使用相同类型表示反向操作
                    target=ip,
                    status=ActionStatus.SUCCESS,
                    execution_time_ms=execution_time,
                    result=f"IP {ip} 已成功解封",
                    parameters={'rule_id': rule_id}
                )
            else:
                error_msg = f"防火墙API错误: HTTP {response.status_code}"
                logger.error(f"IP解封失败: {ip}, {error_msg}")
                
                return ExecutedAction(
                    action_id=action_id,
                    action_type=ActionType.IP_BLOCK,
                    target=ip,
                    status=ActionStatus.FAILED,
                    execution_time_ms=execution_time,
                    result=f"解封失败: {error_msg}",
                    error_message=error_msg,
                    parameters={'rule_id': rule_id}
                )
                
        except Exception as e:
            execution_time = (datetime.utcnow() - start_time).total_seconds() * 1000
            error_msg = f"解封操作异常: {str(e)}"
            logger.error(f"IP解封异常: {ip}, {error_msg}")
            
            return ExecutedAction(
                action_id=action_id,
                action_type=ActionType.IP_BLOCK,
                target=ip,
                status=ActionStatus.FAILED,
                execution_time_ms=execution_time,
                result=f"解封失败: {error_msg}",
                error_message=error_msg,
                parameters={'rule_id': rule_id}
            )
    
    def check_ip_status(self, ip: str) -> Dict[str, Any]:
        """
        检查IP的封禁状态
        
        Args:
            ip: 要检查的IP地址
            
        Returns:
            IP状态信息
        """
        logger.info(f"检查IP封禁状态: {ip}")
        
        try:
            url = f"{self.api_base_url}/rules/status/{ip}"
            response = self.session.get(url, timeout=self.timeout)
            
            if response.status_code == 200:
                data = response.json()
                return {
                    'ip': ip,
                    'is_blocked': data.get('is_blocked', False),
                    'rule_id': data.get('rule_id'),
                    'block_time': data.get('block_time'),
                    'expiry_time': data.get('expiry_time'),
                    'reason': data.get('reason'),
                    'status_check_time': datetime.utcnow().isoformat()
                }
            elif response.status_code == 404:
                return {
                    'ip': ip,
                    'is_blocked': False,
                    'message': 'IP未被封禁',
                    'status_check_time': datetime.utcnow().isoformat()
                }
            else:
                return {
                    'ip': ip,
                    'error': f"状态查询失败: HTTP {response.status_code}",
                    'status_check_time': datetime.utcnow().isoformat()
                }
                
        except Exception as e:
            logger.error(f"检查IP状态异常: {ip}, {e}")
            return {
                'ip': ip,
                'error': f"状态查询异常: {str(e)}",
                'status_check_time': datetime.utcnow().isoformat()
            }
    
    def get_blocked_ips(self) -> List[Dict[str, Any]]:
        """
        获取当前所有被封禁的IP列表
        
        Returns:
            被封禁IP列表
        """
        logger.info("获取被封禁IP列表")
        
        try:
            url = f"{self.api_base_url}/rules/blocked"
            response = self.session.get(url, timeout=self.timeout)
            
            if response.status_code == 200:
                data = response.json()
                return data.get('blocked_ips', [])
            else:
                logger.error(f"获取封禁列表失败: HTTP {response.status_code}")
                return []
                
        except Exception as e:
            logger.error(f"获取封禁列表异常: {e}")
            return []
    
    def test_connectivity(self) -> Dict[str, Any]:
        """
        测试防火墙API连接
        
        Returns:
            连接测试结果
        """
        logger.info("测试防火墙API连接")
        
        try:
            start_time = datetime.utcnow()
            url = f"{self.api_base_url}/health"
            response = self.session.get(url, timeout=self.timeout)
            response_time = (datetime.utcnow() - start_time).total_seconds() * 1000
            
            if response.status_code == 200:
                return {
                    'connected': True,
                    'response_time_ms': response_time,
                    'api_version': response.json().get('version', 'unknown'),
                    'test_time': datetime.utcnow().isoformat()
                }
            else:
                return {
                    'connected': False,
                    'error': f"HTTP {response.status_code}",
                    'response_time_ms': response_time,
                    'test_time': datetime.utcnow().isoformat()
                }
                
        except Exception as e:
            return {
                'connected': False,
                'error': str(e),
                'test_time': datetime.utcnow().isoformat()
            }


# 全局防火墙控制器实例
firewall_controller = FirewallController()


@tool
def block_ip_via_firewall(ip: str, reason: str = "Malicious activity detected", 
                         duration_hours: int = 1) -> Dict[str, Any]:
    """
    通过防火墙封禁恶意IP地址
    
    Args:
        ip: 要封禁的IP地址
        reason: 封禁原因
        duration_hours: 封禁时长（小时）
    
    Returns:
        封禁操作结果
    """
    logger.info(f"执行防火墙IP封禁: {ip}, 时长: {duration_hours}小时, 原因: {reason}")
    
    try:
        # 验证IP地址格式
        import ipaddress
        try:
            ip_obj = ipaddress.ip_address(ip)
        except ValueError:
            return {
                'success': False,
                'ip': ip,
                'error': '无效的IP地址格式',
                'timestamp': datetime.utcnow().isoformat()
            }
        
        # 检查是否为内网IP（可选择性封禁）
        if ip_obj.is_private:
            logger.warning(f"尝试封禁内网IP: {ip}")
        
        # 转换时长为秒
        duration_seconds = duration_hours * 3600
        
        # 执行封禁
        action_result = firewall_controller.block_ip(
            ip=ip,
            duration_seconds=duration_seconds,
            reason=reason
        )
        
        # 转换结果格式
        result = {
            'success': action_result.is_successful(),
            'ip': ip,
            'action_id': action_result.action_id,
            'status': action_result.status.value,
            'result': action_result.result,
            'execution_time_ms': action_result.execution_time_ms,
            'duration_hours': duration_hours,
            'reason': reason,
            'can_rollback': action_result.can_rollback,
            'rollback_action': action_result.rollback_action,
            'timestamp': datetime.utcnow().isoformat()
        }
        
        if action_result.error_message:
            result['error'] = action_result.error_message
        
        if action_result.parameters:
            result['parameters'] = action_result.parameters
        
        logger.info(f"防火墙封禁结果: {ip}, 成功: {result['success']}")
        
        return result
        
    except Exception as e:
        logger.error(f"防火墙封禁异常: {ip}, 错误: {e}")
        return {
            'success': False,
            'ip': ip,
            'error': str(e),
            'timestamp': datetime.utcnow().isoformat()
        }


@tool
def check_firewall_status(ip: str) -> Dict[str, Any]:
    """
    检查IP在防火墙中的封禁状态
    
    Args:
        ip: 要检查的IP地址
    
    Returns:
        IP封禁状态信息
    """
    logger.info(f"检查防火墙IP状态: {ip}")
    
    try:
        status_info = firewall_controller.check_ip_status(ip)
        
        return {
            'ip': ip,
            'status_available': 'error' not in status_info,
            **status_info
        }
        
    except Exception as e:
        logger.error(f"检查防火墙状态异常: {ip}, 错误: {e}")
        return {
            'ip': ip,
            'status_available': False,
            'error': str(e),
            'timestamp': datetime.utcnow().isoformat()
        }


@tool
def unblock_ip_from_firewall(ip: str, rule_id: str = None) -> Dict[str, Any]:
    """
    从防火墙解封IP地址
    
    Args:
        ip: 要解封的IP地址
        rule_id: 封禁规则ID（可选）
    
    Returns:
        解封操作结果
    """
    logger.info(f"执行防火墙IP解封: {ip}, 规则ID: {rule_id}")
    
    try:
        action_result = firewall_controller.unblock_ip(ip, rule_id)
        
        result = {
            'success': action_result.is_successful(),
            'ip': ip,
            'action_id': action_result.action_id,
            'status': action_result.status.value,
            'result': action_result.result,
            'execution_time_ms': action_result.execution_time_ms,
            'rule_id': rule_id,
            'timestamp': datetime.utcnow().isoformat()
        }
        
        if action_result.error_message:
            result['error'] = action_result.error_message
        
        logger.info(f"防火墙解封结果: {ip}, 成功: {result['success']}")
        
        return result
        
    except Exception as e:
        logger.error(f"防火墙解封异常: {ip}, 错误: {e}")
        return {
            'success': False,
            'ip': ip,
            'error': str(e),
            'timestamp': datetime.utcnow().isoformat()
        }


@tool
def test_firewall_connectivity() -> Dict[str, Any]:
    """
    测试防火墙API连接状态
    
    Returns:
        防火墙连接测试结果
    """
    logger.info("测试防火墙连接")
    
    try:
        connectivity_result = firewall_controller.test_connectivity()
        
        return {
            'firewall_available': connectivity_result.get('connected', False),
            **connectivity_result
        }
        
    except Exception as e:
        logger.error(f"防火墙连接测试异常: {e}")
        return {
            'firewall_available': False,
            'error': str(e),
            'timestamp': datetime.utcnow().isoformat()
        }