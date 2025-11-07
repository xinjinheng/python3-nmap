# -*- coding: utf-8 -*-
"""
攻击面建模器 - 整合多源数据构建统一资产知识库
"""

import json
import logging
from typing import Dict, List, Any
from nmap3 import Nmap
from nmap3.nmapparser import NmapCommandParser

logger = logging.getLogger(__name__)

class AttackSurfaceModeler:
    def __init__(self):
        self.nmap = Nmap()
        self.parser = NmapCommandParser(None)
        self.asset_knowledge_base = {}
        
    def integrate_nmap_scan(self, target: str, scan_type: str = "full") -> Dict[str, Any]:
        """
        整合Nmap扫描结果
        
        :param target: 目标IP或域名
        :param scan_type: 扫描类型 (full/quick/version/os)
        :return: 整合后的资产数据
        """
        try:
            if scan_type == "full":
                # 完整扫描：端口+服务+版本+OS
                scan_result = self.nmap.nmap_version_detection(target, args="-O -p- -sV")
            elif scan_type == "quick":
                # 快速扫描：常用端口
                scan_result = self.nmap.scan_top_ports(target, default=100)
            elif scan_type == "version":
                # 版本扫描
                scan_result = self.nmap.nmap_version_detection(target)
            elif scan_type == "os":
                # OS检测
                scan_result = self.nmap.nmap_os_detection(target)
            else:
                raise ValueError(f"不支持的扫描类型: {scan_type}")
            
            # 标准化Nmap结果
            normalized_data = self._normalize_nmap_data(scan_result)
            self._update_knowledge_base(normalized_data)
            
            return normalized_data
        except Exception as e:
            logger.error(f"Nmap扫描整合失败: {str(e)}")
            raise
    
    def integrate_cve_data(self, cve_data: List[Dict[str, Any]]) -> None:
        """
        整合CVE漏洞数据
        
        :param cve_data: CVE漏洞数据列表
        """
        for cve in cve_data:
            self._update_knowledge_base({"cve": [cve]})
    
    def integrate_ioc_data(self, ioc_data: List[Dict[str, Any]]) -> None:
        """
        整合IOC威胁情报数据
        
        :param ioc_data: IOC数据列表
        """
        for ioc in ioc_data:
            self._update_knowledge_base({"ioc": [ioc]})
    
    def integrate_wappalyzer_data(self, wappalyzer_data: Dict[str, Any]) -> None:
        """
        整合Wappalyzer应用栈数据
        
        :param wappalyzer_data: Wappalyzer数据
        """
        self._update_knowledge_base({"wappalyzer": [wappalyzer_data]})
    
    def _normalize_nmap_data(self, scan_result: Dict[str, Any]) -> Dict[str, Any]:
        """
        标准化Nmap扫描结果格式
        """
        normalized = {"assets": []}
        
        for ip, data in scan_result.items():
            if ip in ["runtime", "stats", "task_results"]:
                continue
                
            asset = {
                "ip": ip,
                "hostname": data.get("hostname", []),
                "os": data.get("osmatch", []),
                "ports": [],
                "mac_address": data.get("macaddress", ""),
                "state": data.get("state", {})
            }
            
            for port in data.get("ports", []):
                normalized_port = {
                    "port": int(port.get("portid", 0)),
                    "protocol": port.get("protocol", ""),
                    "state": port.get("state", ""),
                    "service": port.get("service", {}),
                    "cpe": port.get("cpe", []),
                    "scripts": port.get("scripts", [])
                }
                asset["ports"].append(normalized_port)
            
            normalized["assets"].append(asset)
        
        return normalized
    
    def _update_knowledge_base(self, data: Dict[str, Any]) -> None:
        """
        更新知识库
        """
        for key, value in data.items():
            if key not in self.asset_knowledge_base:
                self.asset_knowledge_base[key] = []
            
            if isinstance(value, list):
                self.asset_knowledge_base[key].extend(value)
            else:
                self.asset_knowledge_base[key].append(value)
    
    def get_knowledge_base(self) -> Dict[str, Any]:
        """
        获取完整的资产知识库
        
        :return: 资产知识库
        """
        return self.asset_knowledge_base
    
    def export_knowledge_base(self, file_path: str) -> None:
        """
        导出知识库到JSON文件
        
        :param file_path: 导出文件路径
        """
        with open(file_path, "w", encoding="utf-8") as f:
            json.dump(self.asset_knowledge_base, f, ensure_ascii=False, indent=2)
    
    def import_knowledge_base(self, file_path: str) -> None:
        """
        从JSON文件导入知识库
        
        :param file_path: 导入文件路径
        """
        with open(file_path, "r", encoding="utf-8") as f:
            self.asset_knowledge_base = json.load(f)
