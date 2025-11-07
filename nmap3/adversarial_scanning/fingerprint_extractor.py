# -*- coding: utf-8 -*-
"""
指纹特征提取模块 - 逆向分析Nmap扫描指纹
"""

import logging
import re
import numpy as np
from typing import Dict, List, Any
from scapy.all import rdpcap, TCP, IP

logger = logging.getLogger(__name__)

class FingerprintExtractor:
    def __init__(self):
        """
        初始化指纹提取器
        """
        self.feature_list = [
            "packet_interval",
            "ttl_sequence",
            "tcp_options",
            "window_size",
            "ip_id",
            "user_agent",
            "dns_query_ratio"
        ]
    
    def extract_nmap_fingerprint(self, pcap_file: str) -> Dict[str, Any]:
        """
        从PCAP文件中提取Nmap扫描指纹
        
        :param pcap_file: PCAP文件路径
        :return: 提取的指纹特征
        """
        try:
            packets = rdpcap(pcap_file)
            tcp_packets = [pkt for pkt in packets if TCP in pkt]
            
            if not tcp_packets:
                return {}
            
            # 提取特征
            features = {
                "packet_interval": self._extract_packet_intervals(tcp_packets),
                "ttl_sequence": self._extract_ttl_sequence(tcp_packets),
                "tcp_options": self._extract_tcp_options(tcp_packets),
                "window_size": self._extract_window_sizes(tcp_packets),
                "ip_id": self._extract_ip_ids(tcp_packets),
                "user_agent": self._extract_user_agents(packets),
                "dns_query_ratio": self._extract_dns_query_ratio(packets)
            }
            
            # 生成特征向量
            feature_vector = self._generate_feature_vector(features)
            features["feature_vector"] = feature_vector
            
            return features
            
        except Exception as e:
            logger.error(f"提取指纹失败: {str(e)}")
            raise
    
    def _extract_packet_intervals(self, packets: List) -> Dict[str, float]:
        """
        提取数据包间隔特征
        """
        intervals = []
        
        for i in range(1, len(packets)):
            prev_time = packets[i-1].time
            curr_time = packets[i].time
            interval = curr_time - prev_time
            intervals.append(interval)
        
        if not intervals:
            return {}
            
        return {
            "mean": np.mean(intervals),
            "std": np.std(intervals),
            "min": np.min(intervals),
            "max": np.max(intervals),
            "median": np.median(intervals)
        }
    
    def _extract_ttl_sequence(self, packets: List) -> List[int]:
        """
        提取TTL值序列
        """
        return [pkt[IP].ttl for pkt in packets if IP in pkt]
    
    def _extract_tcp_options(self, packets: List) -> Dict[str, int]:
        """
        提取TCP选项字段组合
        """
        options_count = {}
        
        for pkt in packets:
            if TCP in pkt:
                tcp_options = pkt[TCP].options
                for opt in tcp_options:
                    opt_name = opt[0] if opt else "unknown"
                    options_count[opt_name] = options_count.get(opt_name, 0) + 1
        
        return options_count
    
    def _extract_window_sizes(self, packets: List) -> Dict[str, float]:
        """
        提取TCP窗口大小特征
        """
        window_sizes = [pkt[TCP].window for pkt in packets]
        
        if not window_sizes:
            return {}
            
        return {
            "mean": np.mean(window_sizes),
            "std": np.std(window_sizes),
            "min": np.min(window_sizes),
            "max": np.max(window_sizes)
        }
    
    def _extract_ip_ids(self, packets: List) -> Dict[str, float]:
        """
        提取IP ID字段特征
        """
        ip_ids = [pkt[IP].id for pkt in packets if IP in pkt]
        
        if not ip_ids:
            return {}
            
        return {
            "mean": np.mean(ip_ids),
            "std": np.std(ip_ids),
            "min": np.min(ip_ids),
            "max": np.max(ip_ids)
        }
    
    def _extract_user_agents(self, packets: List) -> List[str]:
        """
        提取HTTP User-Agent
        """
        user_agents = []
        
        for pkt in packets:
            if TCP in pkt and pkt[TCP].dport == 80 or pkt[TCP].sport == 80:
                payload = bytes(pkt[TCP].payload)
                if payload:
                    ua_match = re.search(r"User-Agent: (.*?)
", payload.decode("utf-8", errors="ignore"))
                    if ua_match:
                        user_agents.append(ua_match.group(1))
        
        return list(set(user_agents))
    
    def _extract_dns_query_ratio(self, packets: List) -> float:
        """
        提取DNS查询类型比例
        """
        from scapy.all import DNS
        
        dns_packets = [pkt for pkt in packets if DNS in pkt]
        
        if not dns_packets:
            return 0.0
            
        a_queries = sum(1 for pkt in dns_packets if pkt[DNS].qd and pkt[DNS].qd.qtype == 1)
        total_queries = len(dns_packets)
        
        return a_queries / total_queries if total_queries > 0 else 0.0
    
    def _generate_feature_vector(self, features: Dict[str, Any]) -> np.ndarray:
        """
        生成多维特征向量
        """
        vector = []
        
        # 数据包间隔特征
        if features["packet_interval"]:
            vector.extend([
                features["packet_interval"]["mean"],
                features["packet_interval"]["std"],
                features["packet_interval"]["min"],
                features["packet_interval"]["max"]
            ])
        else:
            vector.extend([0.0, 0.0, 0.0, 0.0])
        
        # TTL序列特征
        if features["ttl_sequence"]:
            vector.extend([
                np.mean(features["ttl_sequence"]),
                np.std(features["ttl_sequence"])
            ])
        else:
            vector.extend([0.0, 0.0])
        
        # TCP窗口大小特征
        if features["window_size"]:
            vector.extend([
                features["window_size"]["mean"],
                features["window_size"]["std"]
            ])
        else:
            vector.extend([0.0, 0.0])
        
        # DNS查询比例
        vector.append(features["dns_query_ratio"])
        
        return np.array(vector)
    
    def compare_fingerprints(self, fp1: Dict[str, Any], fp2: Dict[str, Any]) -> float:
        """
        比较两个指纹的相似度
        
        :param fp1: 指纹1
        :param fp2: 指纹2
        :return: 相似度 (0-1)
        """
        if not fp1 or not fp2 or "feature_vector" not in fp1 or "feature_vector" not in fp2:
            return 0.0
            
        vec1 = fp1["feature_vector"]
        vec2 = fp2["feature_vector"]
        
        # 计算余弦相似度
        dot_product = np.dot(vec1, vec2)
        norm1 = np.linalg.norm(vec1)
        norm2 = np.linalg.norm(vec2)
        
        if norm1 == 0 or norm2 == 0:
            return 0.0
            
        similarity = dot_product / (norm1 * norm2)
        return float(max(0.0, min(1.0, similarity)))
