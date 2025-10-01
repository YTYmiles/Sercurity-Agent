"""
""""""
MSS智能安全运营Agent - PCAP流量分析工具
下载并分析PCAP文件，检测攻击特征和异常行为
"""

import os
import tempfile
import logging
from typing import Dict, Any, List, Optional
from datetime import datetime
import requests
from langchain_core.tools import tool

from app.core.config import settings
from app.models.report import PCAPAnalysisResult


logger = logging.getLogger(__name__)


class PCAPAnalyzer:
    """PCAP文件分析器"""
    
    def __init__(self):
        self.storage_api_key = settings.storage.storage_api_key
        self.max_file_size = 50 * 1024 * 1024  # 50MB限制
        
    def download_pcap(self, pcap_url: str) -> Optional[str]:
        """
        下载PCAP文件到临时位置
        
        Args:
            pcap_url: PCAP文件URL
            
        Returns:
            本地文件路径或None
        """
        logger.info(f"下载PCAP文件: {pcap_url}")
        
        try:
            headers = {}
            if self.storage_api_key:
                headers['Authorization'] = f'Bearer {self.storage_api_key}'
            
            response = requests.get(
                pcap_url,
                headers=headers,
                timeout=30,
                stream=True
            )
            
            if response.status_code != 200:
                logger.error(f"下载PCAP失败: HTTP {response.status_code}")
                return None
            
            # 检查文件大小
            content_length = response.headers.get('content-length')
            if content_length and int(content_length) > self.max_file_size:
                logger.error(f"PCAP文件过大: {content_length} bytes")
                return None
            
            # 保存到临时文件
            with tempfile.NamedTemporaryFile(delete=False, suffix='.pcap') as tmp_file:
                downloaded_size = 0
                for chunk in response.iter_content(chunk_size=8192):
                    if chunk:
                        tmp_file.write(chunk)
                        downloaded_size += len(chunk)
                        
                        # 检查下载大小限制
                        if downloaded_size > self.max_file_size:
                            logger.error("PCAP文件超过大小限制")
                            os.unlink(tmp_file.name)
                            return None
                
                logger.info(f"PCAP文件下载完成: {tmp_file.name}, 大小: {downloaded_size} bytes")
                return tmp_file.name
                
        except requests.exceptions.Timeout:
            logger.error("下载PCAP文件超时")
            return None
        except requests.exceptions.ConnectionError:
            logger.error("下载PCAP文件连接失败")
            return None
        except Exception as e:
            logger.error(f"下载PCAP文件异常: {e}")
            return None
    
    def analyze_pcap_with_scapy(self, pcap_path: str) -> PCAPAnalysisResult:
        """
        使用Scapy分析PCAP文件
        
        Args:
            pcap_path: PCAP文件路径
            
        Returns:
            PCAP分析结果
        """
        logger.info(f"开始分析PCAP文件: {pcap_path}")
        start_time = datetime.utcnow()
        
        try:
            from scapy.all import rdpcap, Raw, TCP, UDP, ICMP, IP
            
            # 读取PCAP文件
            packets = rdpcap(pcap_path)
            total_packets = len(packets)
            
            logger.info(f"PCAP文件包含{total_packets}个数据包")
            
            # 初始化分析结果
            findings = []
            protocol_stats = {}
            port_stats = {}
            threat_indicators = []
            attack_patterns = []
            suspicious_count = 0
            
            # 攻击特征模式
            attack_signatures = [
                (b'system(', 'Command Injection'),
                (b'exec(', 'Command Injection'),
                (b'shell', 'Shell Access'),
                (b'cmd=', 'Command Injection'),
                (b'union select', 'SQL Injection'),
                (b'<script>', 'XSS Attack'),
                (b'../../', 'Path Traversal'),
                (b'../..\\', 'Path Traversal'),
                (b'<?php', 'PHP Code Injection'),
                (b'eval(', 'Code Injection'),
                (b'base64_decode', 'Encoded Payload'),
                (b'/bin/sh', 'Shell Execution'),
                (b'/bin/bash', 'Shell Execution'),
                (b'wget ', 'Download Command'),
                (b'curl ', 'Download Command'),
                (b'nc -', 'Netcat Command'),
                (b'whoami', 'Reconnaissance'),
                (b'uname -a', 'Reconnaissance'),
                (b'id;', 'Command Chaining')
            ]
            
            # 分析每个数据包
            for i, packet in enumerate(packets):
                try:
                    # 协议统计
                    if packet.haslayer(TCP):
                        protocol_stats['TCP'] = protocol_stats.get('TCP', 0) + 1
                        if packet[TCP].dport:
                            port_stats[packet[TCP].dport] = port_stats.get(packet[TCP].dport, 0) + 1
                    elif packet.haslayer(UDP):
                        protocol_stats['UDP'] = protocol_stats.get('UDP', 0) + 1
                        if packet[UDP].dport:
                            port_stats[packet[UDP].dport] = port_stats.get(packet[UDP].dport, 0) + 1
                    elif packet.haslayer(ICMP):
                        protocol_stats['ICMP'] = protocol_stats.get('ICMP', 0) + 1
                    
                    # 载荷分析
                    if packet.haslayer(Raw):
                        try:
                            payload = packet[Raw].load
                            
                            # 检测攻击特征
                            for signature, attack_type in attack_signatures:
                                if signature in payload.lower():
                                    suspicious_count += 1
                                    
                                    # 提取载荷片段
                                    payload_str = payload.decode('utf-8', errors='ignore')
                                    snippet_start = max(0, payload_str.lower().find(signature.decode()) - 50)
                                    snippet_end = min(len(payload_str), snippet_start + 200)
                                    snippet = payload_str[snippet_start:snippet_end]
                                    
                                    finding = {
                                        "packet_number": i + 1,
                                        "attack_type": attack_type,
                                        "signature": signature.decode(),
                                        "snippet": snippet,
                                        "severity": "high" if attack_type in [
                                            'Command Injection', 'Shell Access', 'Code Injection'
                                        ] else "medium",
                                        "src_ip": str(packet[IP].src) if packet.haslayer(IP) else "unknown",
                                        "dst_ip": str(packet[IP].dst) if packet.haslayer(IP) else "unknown"
                                    }
                                    
                                    findings.append(finding)
                                    
                                    if attack_type not in attack_patterns:
                                        attack_patterns.append(attack_type)
                                    
                                    break  # 避免重复检测同一数据包
                                    
                        except Exception as e:
                            logger.debug(f"解析数据包载荷失败: {e}")
                            continue
                
                except Exception as e:
                    logger.debug(f"分析数据包{i+1}时出错: {e}")
                    continue
            
            # 生成威胁指标
            if suspicious_count > 0:
                threat_indicators.append(f"检测到{suspicious_count}个可疑数据包")
            
            if 'Command Injection' in attack_patterns:
                threat_indicators.append("发现命令注入攻击特征")
            
            if 'SQL Injection' in attack_patterns:
                threat_indicators.append("发现SQL注入攻击特征")
            
            if 'Shell Access' in attack_patterns:
                threat_indicators.append("发现Shell访问尝试")
            
            # 端口分析
            suspicious_ports = {22, 23, 3389, 4444, 5555, 6666, 8080, 9999}
            for port in port_stats:
                if port in suspicious_ports:
                    threat_indicators.append(f"检测到对敏感端口{port}的访问")
            
            # 计算风险级别
            if suspicious_count == 0:
                risk_level = "low"
            elif suspicious_count < 5:
                risk_level = "medium"
            else:
                risk_level = "high"
            
            # 生成总结
            analysis_duration = (datetime.utcnow() - start_time).total_seconds() * 1000
            
            if suspicious_count == 0:
                summary = f"分析{total_packets}个数据包，未发现明显攻击特征"
            else:
                attack_types_str = ", ".join(set(attack_patterns))
                summary = f"分析{total_packets}个数据包，发现{suspicious_count}个可疑活动，主要攻击类型：{attack_types_str}"
            
            logger.info(f"PCAP分析完成: {summary}")
            
            return PCAPAnalysisResult(
                total_packets=total_packets,
                suspicious_packets=suspicious_count,
                analysis_duration_ms=analysis_duration,
                findings=findings[:10],  # 限制返回数量
                protocol_stats=protocol_stats,
                port_stats=dict(list(port_stats.items())[:20]),  # 限制端口统计数量
                threat_indicators=threat_indicators,
                attack_patterns=attack_patterns,
                payload_analysis={
                    "patterns_detected": len(attack_patterns),
                    "total_payloads": sum(1 for p in packets if p.haslayer(Raw))
                },
                summary=summary,
                risk_level=risk_level
            )
            
        except ImportError:
            logger.error("Scapy未安装，无法分析PCAP文件")
            return PCAPAnalysisResult(
                total_packets=0,
                suspicious_packets=0,
                findings=[],
                summary="错误：Scapy未安装",
                risk_level="unknown"
            )
        except Exception as e:
            logger.error(f"PCAP分析失败: {e}")
            analysis_duration = (datetime.utcnow() - start_time).total_seconds() * 1000
            return PCAPAnalysisResult(
                total_packets=0,
                suspicious_packets=0,
                analysis_duration_ms=analysis_duration,
                findings=[],
                summary=f"分析失败: {str(e)}",
                risk_level="unknown"
            )
    
    def analyze_pcap_with_tshark(self, pcap_path: str) -> Dict[str, Any]:
        """
        使用TShark分析PCAP文件（备用方法）
        
        Args:
            pcap_path: PCAP文件路径
            
        Returns:
            TShark分析结果
        """
        logger.info(f"使用TShark分析PCAP: {pcap_path}")
        
        try:
            import subprocess
            
            # 基础统计信息
            cmd_stats = [
                'tshark', '-r', pcap_path, 
                '-q', '-z', 'conv,ip'
            ]
            
            result = subprocess.run(
                cmd_stats, 
                capture_output=True, 
                text=True, 
                timeout=30
            )
            
            if result.returncode == 0:
                return {
                    'tshark_available': True,
                    'conversation_stats': result.stdout,
                    'analysis_method': 'tshark'
                }
            else:
                logger.warning("TShark执行失败")
                return {
                    'tshark_available': False,
                    'error': result.stderr
                }
                
        except subprocess.TimeoutExpired:
            logger.error("TShark执行超时")
            return {
                'tshark_available': False,
                'error': 'TShark execution timeout'
            }
        except FileNotFoundError:
            logger.info("TShark未安装")
            return {
                'tshark_available': False,
                'error': 'TShark not found'
            }
        except Exception as e:
            logger.error(f"TShark分析异常: {e}")
            return {
                'tshark_available': False,
                'error': str(e)
            }
    
    def cleanup_temp_file(self, file_path: str) -> None:
        """清理临时文件"""
        try:
            if os.path.exists(file_path):
                os.unlink(file_path)
                logger.debug(f"已删除临时文件: {file_path}")
        except Exception as e:
            logger.warning(f"清理临时文件失败: {file_path}, 错误: {e}")


# 全局PCAP分析器实例
pcap_analyzer = PCAPAnalyzer()


@tool
def analyze_pcap_traffic(pcap_url: str) -> Dict[str, Any]:
    """
    分析PCAP流量文件，检测攻击特征和异常行为
    
    Args:
        pcap_url: PCAP文件的URL地址
    
    Returns:
        PCAP分析结果，包含数据包统计、发现的威胁、攻击模式等
    """
    logger.info(f"开始分析PCAP流量: {pcap_url}")
    
    if not pcap_url:
        return {
            'error': 'PCAP URL为空',
            'analysis_completed': False,
            'timestamp': datetime.utcnow().isoformat()
        }
    
    temp_file_path = None
    
    try:
        # 下载PCAP文件
        temp_file_path = pcap_analyzer.download_pcap(pcap_url)
        
        if not temp_file_path:
            return {
                'error': '下载PCAP文件失败',
                'pcap_url': pcap_url,
                'analysis_completed': False,
                'timestamp': datetime.utcnow().isoformat()
            }
        
        # 分析PCAP文件
        analysis_result = pcap_analyzer.analyze_pcap_with_scapy(temp_file_path)
        
        # 转换为字典格式
        result = {
            'pcap_url': pcap_url,
            'analysis_completed': True,
            'total_packets': analysis_result.total_packets,
            'suspicious_packets': analysis_result.suspicious_packets,
            'analysis_duration_ms': analysis_result.analysis_duration_ms,
            'threat_score': analysis_result.get_threat_score(),
            'risk_level': analysis_result.risk_level,
            'summary': analysis_result.summary,
            'findings': analysis_result.findings,
            'threat_indicators': analysis_result.threat_indicators,
            'attack_patterns': analysis_result.attack_patterns,
            'protocol_stats': analysis_result.protocol_stats,
            'top_ports': dict(sorted(
                analysis_result.port_stats.items(), 
                key=lambda x: x[1], 
                reverse=True
            )[:10]),
            'payload_analysis': analysis_result.payload_analysis,
            'timestamp': datetime.utcnow().isoformat()
        }
        
        logger.info(f"PCAP分析完成: {pcap_url}, 威胁评分: {result['threat_score']}")
        
        return result
        
    except Exception as e:
        logger.error(f"PCAP分析失败: {pcap_url}, 错误: {e}")
        return {
            'error': str(e),
            'pcap_url': pcap_url,
            'analysis_completed': False,
            'timestamp': datetime.utcnow().isoformat()
        }
    
    finally:
        # 清理临时文件
        if temp_file_path:
            pcap_analyzer.cleanup_temp_file(temp_file_path)


@tool
def quick_pcap_summary(pcap_url: str) -> Dict[str, Any]:
    """
    快速获取PCAP文件摘要信息
    
    Args:
        pcap_url: PCAP文件的URL地址
    
    Returns:
        PCAP文件的基础摘要信息
    """
    logger.info(f"快速分析PCAP摘要: {pcap_url}")
    
    temp_file_path = None
    
    try:
        # 下载文件
        temp_file_path = pcap_analyzer.download_pcap(pcap_url)
        
        if not temp_file_path:
            return {
                'error': '下载PCAP文件失败',
                'pcap_url': pcap_url
            }
        
        # 快速读取基础信息
        from scapy.all import rdpcap
        packets = rdpcap(temp_file_path)
        
        # 基础统计
        total_packets = len(packets)
        protocols = set()
        ports = set()
        ips = set()
        
        for packet in packets[:100]:  # 只分析前100个包以提高速度
            if hasattr(packet, 'proto'):
                protocols.add(packet.proto)
            
            if hasattr(packet, 'dport'):
                ports.add(packet.dport)
            
            if hasattr(packet, 'src'):
                ips.add(packet.src)
            if hasattr(packet, 'dst'):
                ips.add(packet.dst)
        
        return {
            'pcap_url': pcap_url,
            'total_packets': total_packets,
            'unique_protocols': len(protocols),
            'unique_ports': len(ports),
            'unique_ips': len(ips),
            'file_size_mb': round(os.path.getsize(temp_file_path) / (1024 * 1024), 2),
            'quick_analysis': True,
            'timestamp': datetime.utcnow().isoformat()
        }
        
    except Exception as e:
        logger.error(f"快速PCAP分析失败: {pcap_url}, 错误: {e}")
        return {
            'error': str(e),
            'pcap_url': pcap_url,
            'quick_analysis': False,
            'timestamp': datetime.utcnow().isoformat()
        }
    
    finally:
        if temp_file_path:
            pcap_analyzer.cleanup_temp_file(temp_file_path)