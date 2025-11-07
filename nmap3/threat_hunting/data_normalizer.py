# -*- coding: utf-8 -*-
"""
数据标准化与归一化模块 - 处理多工具扫描结果的标准化
"""

import logging
import json
import xml.etree.ElementTree as ET
import numpy as np
from typing import Dict, Any, List
from gensim.models import Word2Vec

logger = logging.getLogger(__name__)

class DataNormalizer:
    def __init__(self):
        """
        初始化数据标准化器
        """
        self.asset_model = {
            "ip": "",
            "port": 0,
            "protocol": "",
            "state": "",
            "service": "",
            "version": "",
            "os": "",
            "vendor": "",
            "cpe": "",
            "vulnerabilities": [],
            "traffic_features": {},
            "timestamp": 0,
            "source_tool": "",
            "confidence": 0.0,
            "tags": [],
            "location": "",
            "owner": "",
            "notes": ""
        }
        
        # 初始化Word2Vec模型
        self.w2v_model = None
        
        logger.info("数据标准化器已初始化")
    
    def normalize_nmap_xml(self, xml_content: str) -> List[Dict[str, Any]]:
        """
        标准化Nmap XML结果
        
        :param xml_content: Nmap XML内容
        :return: 标准化后的结果列表
        """
        try:
            root = ET.fromstring(xml_content)
            normalized_results = []
            
            for host in root.findall(".//host"):
                ip = host.find(".//address[@addrtype='ipv4']").attrib["addr"]
                
                # 获取OS信息
                os_info = host.find(".//os")
                os = ""
                if os_info:
                    osmatch = os_info.find(".//osmatch")
                    if osmatch:
                        os = osmatch.attrib["name"]
                
                # 获取端口信息
                ports = host.find(".//ports")
                if ports:
                    for port in ports.findall(".//port"):
                        port_num = int(port.attrib["portid"])
                        protocol = port.attrib["protocol"]
                        
                        state = port.find(".//state").attrib["state"]
                        
                        service = port.find(".//service")
                        service_name = service.attrib["name"] if service else ""
                        version = service.attrib["version"] if service and "version" in service.attrib else ""
                        
                        # 创建标准化资产
                        asset = self.asset_model.copy()
                        asset.update({
                            "ip": ip,
                            "port": port_num,
                            "protocol": protocol,
                            "state": state,
                            "service": service_name,
                            "version": version,
                            "os": os,
                            "source_tool": "nmap",
                            "timestamp": int(root.attrib["start"])
                        })
                        
                        normalized_results.append(asset)
            
            logger.info(f"Nmap XML标准化完成，共处理 {len(normalized_results)} 个资产")
            return normalized_results
            
        except Exception as e:
            logger.error(f"Nmap XML标准化失败: {str(e)}")
            raise
    
    def normalize_masscan_json(self, json_content: str) -> List[Dict[str, Any]]:
        """
        标准化Masscan JSON结果
        
        :param json_content: Masscan JSON内容
        :return: 标准化后的结果列表
        """
        try:
            data = json.loads(json_content)
            normalized_results = []
            
            for result in data:
                if result["type"] == "result":
                    asset = self.asset_model.copy()
                    asset.update({
                        "ip": result["ip"],
                        "port": result["port"],
                        "protocol": result["proto"],
                        "state": "open",
                        "source_tool": "masscan",
                        "timestamp": result["timestamp"]
                    })
                    normalized_results.append(asset)
            
            logger.info(f"Masscan JSON标准化完成，共处理 {len(normalized_results)} 个资产")
            return normalized_results
            
        except Exception as e:
            logger.error(f"Masscan JSON标准化失败: {str(e)}")
            raise
    
    def normalize_zmap_json(self, json_content: str) -> List[Dict[str, Any]]:
        """
        标准化Zmap JSON结果
        
        :param json_content: Zmap JSON内容
        :return: 标准化后的结果列表
        """
        try:
            data = json.loads(json_content)
            normalized_results = []
            
            for result in data:
                asset = self.asset_model.copy()
                asset.update({
                    "ip": result["saddr"],
                    "port": result["dport"],
                    "protocol": "tcp",
                    "state": "open",
                    "source_tool": "zmap",
                    "timestamp": result["timestamp"]
                })
                normalized_results.append(asset)
            
            logger.info(f"Zmap JSON标准化完成，共处理 {len(normalized_results)} 个资产")
            return normalized_results
            
        except Exception as e:
            logger.error(f"Zmap JSON标准化失败: {str(e)}")
            raise
    
    def normalize_nuclei_json(self, json_content: str) -> List[Dict[str, Any]]:
        """
        标准化Nuclei JSON结果
        
        :param json_content: Nuclei JSON内容
        :return: 标准化后的结果列表
        """
        try:
            data = json.loads(json_content)
            normalized_results = []
            
            for result in data:
                # 解析URL获取IP和端口
                url = result["matched-at"]
                # 简单解析URL，实际可能需要更复杂的处理
                ip = url.split("://")[1].split(":")[0]
                port = int(url.split(":")[2].split("/")[0]) if ":" in url.split("://")[1] else 80
                
                asset = self.asset_model.copy()
                asset.update({
                    "ip": ip,
                    "port": port,
                    "protocol": "tcp",
                    "state": "open",
                    "service": "http",
                    "vulnerabilities": [{"cve": result["info"], "severity": result["severity"]}],
                    "source_tool": "nuclei",
                    "timestamp": result["timestamp"]
                })
                normalized_results.append(asset)
            
            logger.info(f"Nuclei JSON标准化完成，共处理 {len(normalized_results)} 个资产")
            return normalized_results
            
        except Exception as e:
            logger.error(f"Nuclei JSON标准化失败: {str(e)}")
            raise
    
    def normalize_wireshark_pcap(self, pcap_content: bytes) -> List[Dict[str, Any]]:
        """
        标准化Wireshark PCAP结果
        
        :param pcap_content: PCAP文件内容
        :return: 标准化后的结果列表
        """
        try:
            # 这里只是模拟实现，实际需要使用scapy等库解析PCAP
            normalized_results = []
            
            # 模拟解析结果
            asset = self.asset_model.copy()
            asset.update({
                "ip": "192.168.1.1",
                "port": 80,
                "protocol": "tcp",
                "state": "open",
                "service": "http",
                "traffic_features": {
                    "packet_count": 100,
                    "avg_packet_size": 500,
                    "tcp_flags": {"syn": 20, "ack": 80},
                    "http_methods": {"GET": 70, "POST": 30}
                },
                "source_tool": "wireshark",
                "timestamp": 1620000000
            })
            normalized_results.append(asset)
            
            logger.info(f"Wireshark PCAP标准化完成，共处理 {len(normalized_results)} 个资产")
            return normalized_results
            
        except Exception as e:
            logger.error(f"Wireshark PCAP标准化失败: {str(e)}")
            raise
    
    def train_word2vec(self, texts: List[str]) -> None:
        """
        训练Word2Vec模型
        
        :param texts: 文本数据列表
        """
        try:
            # 准备训练数据
            sentences = [text.split() for text in texts]
            
            # 训练模型
            self.w2v_model = Word2Vec(sentences, vector_size=100, window=5, min_count=1, workers=4)
            
            logger.info("Word2Vec模型训练完成")
            
        except Exception as e:
            logger.error(f"Word2Vec模型训练失败: {str(e)}")
            raise
    
    def text_to_vector(self, text: str) -> np.ndarray:
        """
        将文本转换为向量
        
        :param text: 文本
        :return: 向量
        """
        try:
            if not self.w2v_model:
                raise ValueError("Word2Vec模型尚未训练")
            
            words = text.split()
            vectors = [self.w2v_model.wv[word] for word in words if word in self.w2v_model.wv]
            
            if not vectors:
                return np.zeros(100)
            
            return np.mean(vectors, axis=0)
            
        except Exception as e:
            logger.error(f"文本转向量失败: {str(e)}")
            raise
    
    def normalize_field_names(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """
        标准化字段名称
        
        :param data: 原始数据
        :return: 标准化后的数据
        """
        field_mappings = {
            "ip_address": "ip",
            "port_number": "port",
            "proto": "protocol",
            "status": "state",
            "product": "service",
            "version_info": "version",
            "os_name": "os",
            "os_vendor": "vendor",
            "cpe_list": "cpe",
            "vulns": "vulnerabilities",
            "traffic": "traffic_features",
            "time": "timestamp",
            "tool": "source_tool",
            "conf": "confidence",
            "tag_list": "tags",
            "loc": "location",
            "user": "owner",
            "comment": "notes"
        }
        
        normalized_data = {}
        for key, value in data.items():
            normalized_key = field_mappings.get(key.lower(), key)
            normalized_data[normalized_key] = value
        
        return normalized_data
