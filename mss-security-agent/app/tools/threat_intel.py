"""
""""""
MSS智能安全运营Agent - 威胁情报查询工具
支持多个威胁情报源的IP、域名、文件哈希查询
"""

import asyncio
import logging
from typing import Dict, Any, List, Optional
from datetime import datetime
import hashlib
import requests
from langchain_core.tools import tool

from app.core.config import settings
from app.models.report import ThreatIntelResult


logger = logging.getLogger(__name__)


class ThreatIntelClient:
    """威胁情报客户端基类"""
    
    def __init__(self, name: str, api_key: str, base_url: str):
        self.name = name
        self.api_key = api_key
        self.base_url = base_url
        self.session = requests.Session()
        self.session.timeout = settings.threat_intel.request_timeout
        
    def query_ip(self, ip: str) -> ThreatIntelResult:
        """查询IP威胁情报（子类实现）"""
        raise NotImplementedError
    
    def query_domain(self, domain: str) -> ThreatIntelResult:
        """查询域名威胁情报（子类实现）"""
        raise NotImplementedError
    
    def query_hash(self, file_hash: str) -> ThreatIntelResult:
        """查询文件哈希威胁情报（子类实现）"""
        raise NotImplementedError


class VirusTotalClient(ThreatIntelClient):
    """VirusTotal威胁情报客户端"""
    
    def __init__(self):
        super().__init__(
            name="VirusTotal",
            api_key=settings.threat_intel.virustotal_api_key,
            base_url=settings.threat_intel.virustotal_base_url
        )
    
    def query_ip(self, ip: str) -> ThreatIntelResult:
        """查询IP威胁情报"""
        start_time = datetime.utcnow()
        
        try:
            # VirusTotal API v3格式
            url = f"https://www.virustotal.com/vtapi/v2/ip-address/report"
            params = {
                'apikey': self.api_key,
                'ip': ip
            }
            
            response = self.session.get(url, params=params)
            response_time = (datetime.utcnow() - start_time).total_seconds() * 1000
            
            if response.status_code == 200:
                data = response.json()
                
                # 解析威胁信息
                is_malicious = data.get('detected_urls', []) or data.get('detected_samples', [])
                
                # 提取威胁类型
                threat_types = []
                if data.get('detected_urls'):
                    threat_types.append('malicious_url')
                if data.get('detected_samples'):
                    threat_types.append('malware_hosting')
                
                # 计算置信度
                confidence = self._calculate_vt_confidence(data)
                
                return ThreatIntelResult(
                    source=self.name,
                    query_type="ip",
                    query_value=ip,
                    is_malicious=bool(is_malicious),
                    threat_types=threat_types,
                    confidence_score=confidence,
                    details={
                        'detected_urls_count': len(data.get('detected_urls', [])),
                        'detected_samples_count': len(data.get('detected_samples', [])),
                        'country': data.get('country'),
                        'as_owner': data.get('as_owner')
                    },
                    raw_response=data,
                    response_time_ms=response_time
                )
            else:
                logger.error(f"VirusTotal API error: {response.status_code}")
                return self._create_error_result(ip, "ip", response.status_code, response_time)
                
        except Exception as e:
            logger.error(f"VirusTotal IP查询失败: {e}")
            response_time = (datetime.utcnow() - start_time).total_seconds() * 1000
            return self._create_error_result(ip, "ip", str(e), response_time)
    
    def query_domain(self, domain: str) -> ThreatIntelResult:
        """查询域名威胁情报"""
        start_time = datetime.utcnow()
        
        try:
            url = f"https://www.virustotal.com/vtapi/v2/domain/report"
            params = {
                'apikey': self.api_key,
                'domain': domain
            }
            
            response = self.session.get(url, params=params)
            response_time = (datetime.utcnow() - start_time).total_seconds() * 1000
            
            if response.status_code == 200:
                data = response.json()
                
                # 解析威胁信息
                detected_urls = data.get('detected_urls', [])
                detected_samples = data.get('detected_samples', [])
                is_malicious = bool(detected_urls or detected_samples)
                
                threat_types = []
                if detected_urls:
                    threat_types.append('malicious_domain')
                if detected_samples:
                    threat_types.append('malware_distribution')
                
                confidence = self._calculate_vt_confidence(data)
                
                return ThreatIntelResult(
                    source=self.name,
                    query_type="domain",
                    query_value=domain,
                    is_malicious=is_malicious,
                    threat_types=threat_types,
                    confidence_score=confidence,
                    details={
                        'detected_urls_count': len(detected_urls),
                        'detected_samples_count': len(detected_samples),
                        'whois_timestamp': data.get('whois_timestamp'),
                        'categories': data.get('categories', [])
                    },
                    raw_response=data,
                    response_time_ms=response_time
                )
            else:
                logger.error(f"VirusTotal Domain API error: {response.status_code}")
                return self._create_error_result(domain, "domain", response.status_code, response_time)
                
        except Exception as e:
            logger.error(f"VirusTotal域名查询失败: {e}")
            response_time = (datetime.utcnow() - start_time).total_seconds() * 1000
            return self._create_error_result(domain, "domain", str(e), response_time)
    
    def _calculate_vt_confidence(self, data: Dict[str, Any]) -> float:
        """计算VirusTotal置信度"""
        # 基于检测到的URL和样本数量计算置信度
        detected_urls = len(data.get('detected_urls', []))
        detected_samples = len(data.get('detected_samples', []))
        
        if detected_urls == 0 and detected_samples == 0:
            return 0.1  # 低置信度（无威胁）
        
        # 检测数量越多，置信度越高
        score = min(0.5 + (detected_urls + detected_samples) * 0.1, 0.95)
        return score
    
    def _create_error_result(self, query_value: str, query_type: str, 
                           error: Any, response_time: float) -> ThreatIntelResult:
        """创建错误结果"""
        return ThreatIntelResult(
            source=self.name,
            query_type=query_type,
            query_value=query_value,
            is_malicious=False,
            threat_types=[],
            confidence_score=0.0,
            details={'error': str(error)},
            response_time_ms=response_time
        )


class AlienVaultClient(ThreatIntelClient):
    """AlienVault OTX威胁情报客户端"""
    
    def __init__(self):
        super().__init__(
            name="AlienVault_OTX",
            api_key=settings.threat_intel.alienvault_api_key,
            base_url="https://otx.alienvault.com/api/v1"
        )
    
    def query_ip(self, ip: str) -> ThreatIntelResult:
        """查询IP威胁情报"""
        start_time = datetime.utcnow()
        
        try:
            url = f"{self.base_url}/indicators/IPv4/{ip}/general"
            headers = {'X-OTX-API-KEY': self.api_key}
            
            response = self.session.get(url, headers=headers)
            response_time = (datetime.utcnow() - start_time).total_seconds() * 1000
            
            if response.status_code == 200:
                data = response.json()
                
                # 解析威胁信息
                pulse_info = data.get('pulse_info', {})
                pulses = pulse_info.get('pulses', [])
                
                is_malicious = len(pulses) > 0
                threat_types = []
                
                # 从脉冲中提取威胁类型
                for pulse in pulses:
                    tags = pulse.get('tags', [])
                    threat_types.extend(tags)
                
                # 去重
                threat_types = list(set(threat_types))
                
                confidence = min(0.3 + len(pulses) * 0.1, 0.9) if pulses else 0.1
                
                return ThreatIntelResult(
                    source=self.name,
                    query_type="ip",
                    query_value=ip,
                    is_malicious=is_malicious,
                    threat_types=threat_types,
                    confidence_score=confidence,
                    details={
                        'pulse_count': len(pulses),
                        'reputation': data.get('reputation', 0),
                        'country_code': data.get('country_code'),
                        'asn': data.get('asn')
                    },
                    raw_response=data,
                    response_time_ms=response_time
                )
            else:
                logger.error(f"AlienVault API error: {response.status_code}")
                return self._create_error_result(ip, "ip", response.status_code, response_time)
                
        except Exception as e:
            logger.error(f"AlienVault IP查询失败: {e}")
            response_time = (datetime.utcnow() - start_time).total_seconds() * 1000
            return self._create_error_result(ip, "ip", str(e), response_time)
    
    def query_domain(self, domain: str) -> ThreatIntelResult:
        """查询域名威胁情报"""
        start_time = datetime.utcnow()
        
        try:
            url = f"{self.base_url}/indicators/domain/{domain}/general"
            headers = {'X-OTX-API-KEY': self.api_key}
            
            response = self.session.get(url, headers=headers)
            response_time = (datetime.utcnow() - start_time).total_seconds() * 1000
            
            if response.status_code == 200:
                data = response.json()
                
                pulse_info = data.get('pulse_info', {})
                pulses = pulse_info.get('pulses', [])
                
                is_malicious = len(pulses) > 0
                threat_types = []
                
                for pulse in pulses:
                    tags = pulse.get('tags', [])
                    threat_types.extend(tags)
                
                threat_types = list(set(threat_types))
                confidence = min(0.3 + len(pulses) * 0.1, 0.9) if pulses else 0.1
                
                return ThreatIntelResult(
                    source=self.name,
                    query_type="domain",
                    query_value=domain,
                    is_malicious=is_malicious,
                    threat_types=threat_types,
                    confidence_score=confidence,
                    details={
                        'pulse_count': len(pulses),
                        'alexa_rank': data.get('alexa'),
                        'whois': data.get('whois')
                    },
                    raw_response=data,
                    response_time_ms=response_time
                )
            else:
                logger.error(f"AlienVault Domain API error: {response.status_code}")
                return self._create_error_result(domain, "domain", response.status_code, response_time)
                
        except Exception as e:
            logger.error(f"AlienVault域名查询失败: {e}")
            response_time = (datetime.utcnow() - start_time).total_seconds() * 1000
            return self._create_error_result(domain, "domain", str(e), response_time)
    
    def _create_error_result(self, query_value: str, query_type: str, 
                           error: Any, response_time: float) -> ThreatIntelResult:
        """创建错误结果"""
        return ThreatIntelResult(
            source=self.name,
            query_type=query_type,
            query_value=query_value,
            is_malicious=False,
            threat_types=[],
            confidence_score=0.0,
            details={'error': str(error)},
            response_time_ms=response_time
        )


class ThreatIntelAggregator:
    """威胁情报聚合器"""
    
    def __init__(self):
        self.clients = []
        
        # 初始化可用的威胁情报源
        if settings.threat_intel.virustotal_api_key:
            self.clients.append(VirusTotalClient())
            
        if settings.threat_intel.alienvault_api_key:
            self.clients.append(AlienVaultClient())
        
        logger.info(f"初始化威胁情报聚合器，共{len(self.clients)}个情报源")
    
    async def query_ip_async(self, ip: str) -> List[ThreatIntelResult]:
        """异步查询IP威胁情报"""
        if not self.clients:
            logger.warning("没有配置威胁情报源")
            return []
        
        # 并发查询所有情报源
        tasks = []
        for client in self.clients:
            task = asyncio.create_task(
                asyncio.to_thread(client.query_ip, ip)
            )
            tasks.append(task)
        
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        # 过滤异常结果
        valid_results = []
        for result in results:
            if isinstance(result, ThreatIntelResult):
                valid_results.append(result)
            else:
                logger.error(f"威胁情报查询异常: {result}")
        
        return valid_results
    
    async def query_domain_async(self, domain: str) -> List[ThreatIntelResult]:
        """异步查询域名威胁情报"""
        if not self.clients:
            logger.warning("没有配置威胁情报源")
            return []
        
        tasks = []
        for client in self.clients:
            task = asyncio.create_task(
                asyncio.to_thread(client.query_domain, domain)
            )
            tasks.append(task)
        
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        valid_results = []
        for result in results:
            if isinstance(result, ThreatIntelResult):
                valid_results.append(result)
            else:
                logger.error(f"威胁情报查询异常: {result}")
        
        return valid_results
    
    def aggregate_results(self, results: List[ThreatIntelResult]) -> Dict[str, Any]:
        """聚合威胁情报结果"""
        if not results:
            return {
                'is_malicious': False,
                'confidence': 0.0,
                'threat_types': [],
                'sources_count': 0,
                'malicious_sources': [],
                'summary': '无威胁情报数据'
            }
        
        # 统计恶意判定
        malicious_sources = [r.source for r in results if r.is_malicious]
        malicious_count = len(malicious_sources)
        total_sources = len(results)
        
        # 聚合威胁类型
        all_threat_types = []
        for result in results:
            all_threat_types.extend(result.threat_types)
        unique_threat_types = list(set(all_threat_types))
        
        # 计算聚合置信度
        if malicious_count == 0:
            aggregate_confidence = 0.1
            is_malicious = False
        elif malicious_count == total_sources:
            # 所有源都认为恶意
            avg_confidence = sum(r.confidence_score for r in results if r.is_malicious) / malicious_count
            aggregate_confidence = min(0.95, avg_confidence + 0.2)
            is_malicious = True
        else:
            # 部分源认为恶意
            malicious_ratio = malicious_count / total_sources
            avg_confidence = sum(r.confidence_score for r in results if r.is_malicious) / malicious_count
            aggregate_confidence = avg_confidence * malicious_ratio
            is_malicious = aggregate_confidence > 0.5
        
        # 生成总结
        if malicious_count == 0:
            summary = f"所有{total_sources}个威胁情报源均未发现威胁"
        elif malicious_count == total_sources:
            summary = f"所有{total_sources}个威胁情报源均标记为恶意"
        else:
            summary = f"{malicious_count}/{total_sources}个威胁情报源标记为恶意"
        
        return {
            'is_malicious': is_malicious,
            'confidence': aggregate_confidence,
            'threat_types': unique_threat_types,
            'sources_count': total_sources,
            'malicious_sources': malicious_sources,
            'malicious_count': malicious_count,
            'summary': summary,
            'detailed_results': results
        }


# 全局威胁情报聚合器实例
threat_intel_aggregator = ThreatIntelAggregator()


@tool
async def query_threat_intel(ip_or_domain: str) -> Dict[str, Any]:
    """
    查询IP或域名的威胁情报信息
    
    Args:
        ip_or_domain: 要查询的IP地址或域名
    
    Returns:
        威胁情报查询结果，包含是否恶意、置信度、威胁类型等信息
    """
    logger.info(f"开始查询威胁情报: {ip_or_domain}")
    
    try:
        # 判断是IP还是域名
        import ipaddress
        try:
            ipaddress.ip_address(ip_or_domain)
            query_type = "ip"
        except ValueError:
            query_type = "domain"
        
        # 查询威胁情报
        if query_type == "ip":
            results = await threat_intel_aggregator.query_ip_async(ip_or_domain)
        else:
            results = await threat_intel_aggregator.query_domain_async(ip_or_domain)
        
        # 聚合结果
        aggregated = threat_intel_aggregator.aggregate_results(results)
        
        logger.info(f"威胁情报查询完成: {ip_or_domain}, 结果: {aggregated['summary']}")
        
        return {
            'query_target': ip_or_domain,
            'query_type': query_type,
            'timestamp': datetime.utcnow().isoformat(),
            **aggregated
        }
        
    except Exception as e:
        logger.error(f"威胁情报查询失败: {ip_or_domain}, 错误: {e}")
        return {
            'query_target': ip_or_domain,
            'query_type': 'unknown',
            'is_malicious': False,
            'confidence': 0.0,
            'error': str(e),
            'timestamp': datetime.utcnow().isoformat()
        }


@tool
def query_ip_reputation(ip: str) -> Dict[str, Any]:
    """
    快速查询IP信誉信息（同步版本）
    
    Args:
        ip: 要查询的IP地址
    
    Returns:
        IP信誉查询结果
    """
    logger.info(f"快速查询IP信誉: {ip}")
    
    try:
        # 使用第一个可用的威胁情报客户端进行快速查询
        if threat_intel_aggregator.clients:
            client = threat_intel_aggregator.clients[0]
            result = client.query_ip(ip)
            
            return {
                'ip': ip,
                'is_malicious': result.is_malicious,
                'confidence': result.confidence_score,
                'threat_types': result.threat_types,
                'source': result.source,
                'response_time_ms': result.response_time_ms,
                'timestamp': datetime.utcnow().isoformat()
            }
        else:
            return {
                'ip': ip,
                'is_malicious': False,
                'confidence': 0.0,
                'error': '无可用威胁情报源',
                'timestamp': datetime.utcnow().isoformat()
            }
            
    except Exception as e:
        logger.error(f"IP信誉查询失败: {ip}, 错误: {e}")
        return {
            'ip': ip,
            'is_malicious': False,
            'confidence': 0.0,
            'error': str(e),
            'timestamp': datetime.utcnow().isoformat()
        }