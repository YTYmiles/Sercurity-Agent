"""
""""""
MSS智能安全运营Agent - CMDB资产查询工具
查询目标资产的上下文信息，包括资产重要性、业务属性等
"""

import logging
from typing import Dict, Any, Optional, List
from datetime import datetime
import requests
from langchain_core.tools import tool

from app.core.config import settings
from app.models.report import AssetContextResult


logger = logging.getLogger(__name__)


class CMDBClient:
    """CMDB客户端"""
    
    def __init__(self):
        self.base_url = settings.cmdb.api_base_url
        self.api_key = settings.cmdb.api_key
        self.timeout = settings.cmdb.timeout
        self.session = requests.Session()
        
        # 设置认证头
        if self.api_key:
            self.session.headers.update({
                'Authorization': f'Bearer {self.api_key}',
                'Content-Type': 'application/json'
            })
    
    def query_asset_by_ip(self, ip: str) -> Optional[AssetContextResult]:
        """
        根据IP查询资产信息
        
        Args:
            ip: 目标IP地址
            
        Returns:
            资产上下文结果或None
        """
        logger.info(f"查询资产信息: {ip}")
        
        try:
            # 构建查询URL
            url = f"{self.base_url}/assets/search"
            params = {
                'ip_address': ip,
                'include_details': 'true'
            }
            
            response = self.session.get(
                url, 
                params=params, 
                timeout=self.timeout
            )
            
            if response.status_code == 200:
                data = response.json()
                assets = data.get('assets', [])
                
                if assets:
                    # 取第一个匹配的资产
                    asset_data = assets[0]
                    return self._parse_asset_data(asset_data)
                else:
                    logger.warning(f"未找到IP {ip} 对应的资产信息")
                    return None
                    
            elif response.status_code == 404:
                logger.info(f"IP {ip} 在CMDB中不存在")
                return None
            else:
                logger.error(f"CMDB查询失败: HTTP {response.status_code}")
                return None
                
        except requests.exceptions.Timeout:
            logger.error(f"CMDB查询超时: {ip}")
            return None
        except requests.exceptions.ConnectionError:
            logger.error(f"CMDB连接失败: {ip}")
            return None
        except Exception as e:
            logger.error(f"CMDB查询异常: {ip}, 错误: {e}")
            return None
    
    def query_asset_by_hostname(self, hostname: str) -> Optional[AssetContextResult]:
        """
        根据主机名查询资产信息
        
        Args:
            hostname: 主机名
            
        Returns:
            资产上下文结果或None
        """
        logger.info(f"根据主机名查询资产: {hostname}")
        
        try:
            url = f"{self.base_url}/assets/search"
            params = {
                'hostname': hostname,
                'include_details': 'true'
            }
            
            response = self.session.get(
                url, 
                params=params, 
                timeout=self.timeout
            )
            
            if response.status_code == 200:
                data = response.json()
                assets = data.get('assets', [])
                
                if assets:
                    asset_data = assets[0]
                    return self._parse_asset_data(asset_data)
                else:
                    logger.warning(f"未找到主机名 {hostname} 对应的资产信息")
                    return None
            else:
                logger.error(f"CMDB主机名查询失败: HTTP {response.status_code}")
                return None
                
        except Exception as e:
            logger.error(f"CMDB主机名查询异常: {hostname}, 错误: {e}")
            return None
    
    def get_asset_dependencies(self, asset_id: str) -> List[Dict[str, Any]]:
        """
        获取资产依赖关系
        
        Args:
            asset_id: 资产ID
            
        Returns:
            依赖关系列表
        """
        try:
            url = f"{self.base_url}/assets/{asset_id}/dependencies"
            
            response = self.session.get(url, timeout=self.timeout)
            
            if response.status_code == 200:
                data = response.json()
                return data.get('dependencies', [])
            else:
                logger.warning(f"获取资产依赖失败: {asset_id}")
                return []
                
        except Exception as e:
            logger.error(f"获取资产依赖异常: {asset_id}, 错误: {e}")
            return []
    
    def get_business_services(self, asset_id: str) -> List[Dict[str, Any]]:
        """
        获取资产关联的业务服务
        
        Args:
            asset_id: 资产ID
            
        Returns:
            业务服务列表
        """
        try:
            url = f"{self.base_url}/assets/{asset_id}/services"
            
            response = self.session.get(url, timeout=self.timeout)
            
            if response.status_code == 200:
                data = response.json()
                return data.get('services', [])
            else:
                logger.warning(f"获取业务服务失败: {asset_id}")
                return []
                
        except Exception as e:
            logger.error(f"获取业务服务异常: {asset_id}, 错误: {e}")
            return []
    
    def _parse_asset_data(self, asset_data: Dict[str, Any]) -> AssetContextResult:
        """
        解析CMDB返回的资产数据
        
        Args:
            asset_data: 原始资产数据
            
        Returns:
            标准化的资产上下文结果
        """
        # 解析开放端口
        open_ports = []
        if 'network_services' in asset_data:
            for service in asset_data['network_services']:
                if service.get('status') == 'active':
                    port = service.get('port')
                    if port:
                        open_ports.append(int(port))
        
        # 解析安装的软件
        installed_software = []
        if 'software_inventory' in asset_data:
            for software in asset_data['software_inventory']:
                name = software.get('name')
                version = software.get('version')
                if name:
                    software_str = f"{name}"
                    if version:
                        software_str += f" {version}"
                    installed_software.append(software_str)
        
        # 解析资产标签
        tags = asset_data.get('tags', [])
        if isinstance(tags, str):
            tags = [tag.strip() for tag in tags.split(',')]
        
        # 解析自定义属性
        custom_attributes = asset_data.get('custom_attributes', {})
        
        # 解析最后更新时间
        last_updated = None
        if 'last_updated' in asset_data:
            try:
                last_updated = datetime.fromisoformat(asset_data['last_updated'].replace('Z', '+00:00'))
            except:
                pass
        
        return AssetContextResult(
            asset_id=asset_data.get('id', 'unknown'),
            ip_address=asset_data.get('ip_address', ''),
            hostname=asset_data.get('hostname'),
            asset_type=asset_data.get('asset_type', 'unknown'),
            business_unit=asset_data.get('business_unit'),
            criticality_level=asset_data.get('criticality_level', 'medium'),
            operating_system=asset_data.get('operating_system'),
            installed_software=installed_software,
            open_ports=open_ports,
            network_segment=asset_data.get('network_segment'),
            vlan_id=asset_data.get('vlan_id'),
            owner=asset_data.get('owner'),
            department=asset_data.get('department'),
            location=asset_data.get('location'),
            tags=tags,
            custom_attributes=custom_attributes,
            last_updated=last_updated
        )


# 全局CMDB客户端实例
cmdb_client = CMDBClient()


@tool
def get_asset_context(ip_address: str) -> Dict[str, Any]:
    """
    获取目标IP的资产上下文信息
    
    Args:
        ip_address: 目标IP地址
    
    Returns:
        资产上下文信息，包括资产类型、重要性级别、业务属性等
    """
    logger.info(f"获取资产上下文: {ip_address}")
    
    try:
        # 查询资产信息
        asset_info = cmdb_client.query_asset_by_ip(ip_address)
        
        if asset_info is None:
            return {
                'ip_address': ip_address,
                'found': False,
                'message': '未在CMDB中找到该IP对应的资产信息',
                'timestamp': datetime.utcnow().isoformat()
            }
        
        # 获取额外信息
        dependencies = cmdb_client.get_asset_dependencies(asset_info.asset_id)
        business_services = cmdb_client.get_business_services(asset_info.asset_id)
        
        # 构建返回结果
        context = {
            'ip_address': ip_address,
            'found': True,
            'asset_id': asset_info.asset_id,
            'hostname': asset_info.hostname,
            'asset_type': asset_info.asset_type,
            'criticality_level': asset_info.criticality_level,
            'is_critical_asset': asset_info.is_critical_asset(),
            'has_sensitive_services': asset_info.has_sensitive_services(),
            'business_unit': asset_info.business_unit,
            'department': asset_info.department,
            'owner': asset_info.owner,
            'location': asset_info.location,
            'operating_system': asset_info.operating_system,
            'open_ports': asset_info.open_ports,
            'network_segment': asset_info.network_segment,
            'vlan_id': asset_info.vlan_id,
            'installed_software_count': len(asset_info.installed_software),
            'dependencies_count': len(dependencies),
            'business_services_count': len(business_services),
            'tags': asset_info.tags,
            'last_updated': asset_info.last_updated.isoformat() if asset_info.last_updated else None,
            'timestamp': datetime.utcnow().isoformat()
        }
        
        # 添加详细信息（可选）
        context['details'] = {
            'installed_software': asset_info.installed_software[:10],  # 限制数量
            'dependencies': dependencies[:5],  # 限制数量
            'business_services': business_services[:5],  # 限制数量
            'custom_attributes': asset_info.custom_attributes
        }
        
        logger.info(f"资产上下文查询成功: {ip_address}, 资产类型: {asset_info.asset_type}, "
                   f"重要性: {asset_info.criticality_level}")
        
        return context
        
    except Exception as e:
        logger.error(f"获取资产上下文失败: {ip_address}, 错误: {e}")
        return {
            'ip_address': ip_address,
            'found': False,
            'error': str(e),
            'timestamp': datetime.utcnow().isoformat()
        }


@tool
def check_asset_criticality(ip_address: str) -> Dict[str, Any]:
    """
    快速检查资产重要性级别
    
    Args:
        ip_address: 目标IP地址
    
    Returns:
        资产重要性信息
    """
    logger.info(f"检查资产重要性: {ip_address}")
    
    try:
        asset_info = cmdb_client.query_asset_by_ip(ip_address)
        
        if asset_info is None:
            return {
                'ip_address': ip_address,
                'found': False,
                'is_critical': False,
                'criticality_level': 'unknown',
                'message': '未找到资产信息'
            }
        
        return {
            'ip_address': ip_address,
            'found': True,
            'asset_id': asset_info.asset_id,
            'asset_type': asset_info.asset_type,
            'is_critical': asset_info.is_critical_asset(),
            'criticality_level': asset_info.criticality_level,
            'has_sensitive_services': asset_info.has_sensitive_services(),
            'business_unit': asset_info.business_unit,
            'department': asset_info.department,
            'open_ports_count': len(asset_info.open_ports),
            'timestamp': datetime.utcnow().isoformat()
        }
        
    except Exception as e:
        logger.error(f"检查资产重要性失败: {ip_address}, 错误: {e}")
        return {
            'ip_address': ip_address,
            'found': False,
            'is_critical': False,
            'criticality_level': 'unknown',
            'error': str(e),
            'timestamp': datetime.utcnow().isoformat()
        }


@tool
def get_network_context(ip_address: str) -> Dict[str, Any]:
    """
    获取网络上下文信息
    
    Args:
        ip_address: 目标IP地址
    
    Returns:
        网络上下文信息
    """
    logger.info(f"获取网络上下文: {ip_address}")
    
    try:
        import ipaddress
        ip_obj = ipaddress.ip_address(ip_address)
        
        # 基础网络信息
        network_info = {
            'ip_address': ip_address,
            'is_private': ip_obj.is_private,
            'is_multicast': ip_obj.is_multicast,
            'is_loopback': ip_obj.is_loopback,
            'is_link_local': ip_obj.is_link_local,
            'version': ip_obj.version
        }
        
        # 如果是私有IP，尝试获取更多上下文
        if ip_obj.is_private:
            asset_info = cmdb_client.query_asset_by_ip(ip_address)
            if asset_info:
                network_info.update({
                    'network_segment': asset_info.network_segment,
                    'vlan_id': asset_info.vlan_id,
                    'location': asset_info.location,
                    'asset_found': True
                })
            else:
                network_info['asset_found'] = False
        
        # 判断网络类型
        if ip_obj.is_private:
            if str(ip_obj).startswith('10.'):
                network_info['network_type'] = 'Class A Private (10.0.0.0/8)'
            elif str(ip_obj).startswith('172.'):
                network_info['network_type'] = 'Class B Private (172.16.0.0/12)'
            elif str(ip_obj).startswith('192.168.'):
                network_info['network_type'] = 'Class C Private (192.168.0.0/16)'
        else:
            network_info['network_type'] = 'Public Internet'
        
        network_info['timestamp'] = datetime.utcnow().isoformat()
        
        return network_info
        
    except Exception as e:
        logger.error(f"获取网络上下文失败: {ip_address}, 错误: {e}")
        return {
            'ip_address': ip_address,
            'error': str(e),
            'timestamp': datetime.utcnow().isoformat()
        }