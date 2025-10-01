"""
""""""
MSS智能安全运营Agent - 工具模块
导出所有可被LangChain Agent调用的工具函数
"""

# 威胁情报工具
from .threat_intel import (
    query_threat_intel,
    query_ip_reputation,
    threat_intel_aggregator
)

# CMDB资产查询工具
from .cmdb_client import (
    get_asset_context,
    check_asset_criticality,
    get_network_context,
    cmdb_client
)

# PCAP流量分析工具
from .pcap_analyzer import (
    analyze_pcap_traffic,
    quick_pcap_summary,
    pcap_analyzer
)

# 防火墙控制工具
from .firewall_controller import (
    block_ip_via_firewall,
    check_firewall_status,
    unblock_ip_from_firewall,
    test_firewall_connectivity,
    firewall_controller
)

# 导出所有工具函数（用于LangChain Agent）
tools = [
    query_threat_intel,
    query_ip_reputation,
    get_asset_context,
    check_asset_criticality,
    get_network_context,
    analyze_pcap_traffic,
    quick_pcap_summary,
    block_ip_via_firewall,
    check_firewall_status,
    unblock_ip_from_firewall,
    test_firewall_connectivity
]

# 导出所有符号
__all__ = [
    # 工具函数
    "query_threat_intel",
    "query_ip_reputation", 
    "get_asset_context",
    "check_asset_criticality",
    "get_network_context",
    "analyze_pcap_traffic",
    "quick_pcap_summary",
    "block_ip_via_firewall",
    "check_firewall_status",
    "unblock_ip_from_firewall",
    "test_firewall_connectivity",
    
    # 工具列表
    "tools",
    
    # 客户端实例
    "threat_intel_aggregator",
    "cmdb_client",
    "pcap_analyzer",
    "firewall_controller"
]