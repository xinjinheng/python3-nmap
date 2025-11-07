# -*- coding: utf-8 -*-
"""
时空关联规则引擎模块 - 实现多维度关联分析
"""

import logging
import datetime
from typing import Dict, Any, List, Tuple

logger = logging.getLogger(__name__)

class CorrelationEngine:
    def __init__(self):
        """
        初始化关联引擎
        """
        self.spatial_rules = {
            "same_ip_different_ports": self._correlate_same_ip_different_ports,
            "same_service_version": self._correlate_same_service_version
        }
        
        self.temporal_rules = {
            "asset_state_change": self._correlate_asset_state_change,
            "attack_chain": self._correlate_attack_chain
        }
        
        self.cross_validation_rules = {
            "nmap_zmap_comparison": self._cross_validate_nmap_zmap,
            "nuclei_cve_correlation": self._cross_validate_nuclei_cve
        }
        
        logger.info("关联引擎已初始化")
    
    def correlate(self, normalized_data: List[Dict[str, Any]], rules: List[str] = None) -> Dict[str, List[Dict[str, Any]]]:
        """
        执行关联分析
        
        :param normalized_data: 标准化数据列表
        :param rules: 要使用的规则列表，默认使用所有规则
        :return: 关联结果
        """
        try:
            results = {}
            
            # 如果没有指定规则，使用所有规则
            if not rules:
                rules = list(self.spatial_rules.keys()) + list(self.temporal_rules.keys()) + list(self.cross_validation_rules.keys())
            
            # 执行空间关联
            for rule in rules:
                if rule in self.spatial_rules:
                    results[rule] = self.spatial_rules[rule](normalized_data)
            
            # 执行时间关联
            for rule in rules:
                if rule in self.temporal_rules:
                    results[rule] = self.temporal_rules[rule](normalized_data)
            
            # 执行工具交叉验证
            for rule in rules:
                if rule in self.cross_validation_rules:
                    results[rule] = self.cross_validation_rules[rule](normalized_data)
            
            logger.info(f"关联分析完成，共执行 {len(rules)} 个规则")
            return results
            
        except Exception as e:
            logger.error(f"关联分析失败: {str(e)}")
            raise
    
    def _correlate_same_ip_different_ports(self, data: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        同一IP的不同端口服务关联
        
        :param data: 标准化数据
        :return: 关联结果
        """
        # 按IP分组
        ip_groups = {}
        for asset in data:
            ip = asset["ip"]
            if ip not in ip_groups:
                ip_groups[ip] = []
            ip_groups[ip].append(asset)
        
        results = []
        
        for ip, assets in ip_groups.items():
            if len(assets) < 2:
                continue
            
            # 提取所有端口和服务
            ports = []
            services = set()
            
            for asset in assets:
                ports.append(asset["port"])
                if asset["service"]:
                    services.add(asset["service"])
            
            results.append({
                "type": "same_ip_different_ports",
                "ip": ip,
                "ports": sorted(ports),
                "services": list(services),
                "asset_count": len(assets),
                "timestamp": max(asset["timestamp"] for asset in assets)
            })
        
        logger.info(f"同一IP不同端口关联完成，找到 {len(results)} 个结果")
        return results
    
    def _correlate_same_service_version(self, data: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        不同IP的相同服务版本关联
        
        :param data: 标准化数据
        :return: 关联结果
        """
        # 按服务和版本分组
        service_version_groups = {}
        for asset in data:
            service = asset["service"]
            version = asset["version"]
            if service and version:
                key = (service, version)
                if key not in service_version_groups:
                    service_version_groups[key] = []
                service_version_groups[key].append(asset)
        
        results = []
        
        for (service, version), assets in service_version_groups.items():
            if len(assets) < 2:
                continue
            
            ips = set(asset["ip"] for asset in assets)
            
            results.append({
                "type": "same_service_version",
                "service": service,
                "version": version,
                "ips": list(ips),
                "asset_count": len(assets),
                "timestamp": max(asset["timestamp"] for asset in assets)
            })
        
        logger.info(f"相同服务版本关联完成，找到 {len(results)} 个结果")
        return results
    
    def _correlate_asset_state_change(self, data: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        同一资产在不同时间点的状态变化
        
        :param data: 标准化数据
        :return: 关联结果
        """
        # 按IP和端口分组
        asset_groups = {}
        for asset in data:
            key = (asset["ip"], asset["port"])
            if key not in asset_groups:
                asset_groups[key] = []
            asset_groups[key].append(asset)
        
        results = []
        
        for (ip, port), assets in asset_groups.items():
            if len(assets) < 2:
                continue
            
            # 按时间排序
            sorted_assets = sorted(assets, key=lambda x: x["timestamp"])
            
            # 检查状态变化
            for i in range(1, len(sorted_assets)):
                prev_asset = sorted_assets[i-1]
                curr_asset = sorted_assets[i]
                
                if prev_asset["state"] != curr_asset["state"]:
                    results.append({
                        "type": "asset_state_change",
                        "ip": ip,
                        "port": port,
                        "prev_state": prev_asset["state"],
                        "curr_state": curr_asset["state"],
                        "prev_time": prev_asset["timestamp"],
                        "curr_time": curr_asset["timestamp"],
                        "time_diff": curr_asset["timestamp"] - prev_asset["timestamp"]
                    })
        
        logger.info(f"资产状态变化关联完成，找到 {len(results)} 个结果")
        return results
    
    def _correlate_attack_chain(self, data: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        跨时间窗口的攻击链关联
        
        :param data: 标准化数据
        :return: 关联结果
        """
        # 按IP分组
        ip_groups = {}
        for asset in data:
            ip = asset["ip"]
            if ip not in ip_groups:
                ip_groups[ip] = []
            ip_groups[ip].append(asset)
        
        results = []
        
        for ip, assets in ip_groups.items():
            # 按时间排序
            sorted_assets = sorted(assets, key=lambda x: x["timestamp"])
            
            # 查找可能的攻击链
            # 这里实现一个简单的攻击链检测：先扫描，再发现漏洞
            scan_assets = [asset for asset in sorted_assets if asset["source_tool"] in ["nmap", "masscan", "zmap"]]
            vuln_assets = [asset for asset in sorted_assets if asset["source_tool"] == "nuclei"]
            
            if scan_assets and vuln_assets:
                latest_scan = max(scan_assets, key=lambda x: x["timestamp"])
                earliest_vuln = min(vuln_assets, key=lambda x: x["timestamp"])
                
                # 如果漏洞在扫描之后发现
                if earliest_vuln["timestamp"] > latest_scan["timestamp"]:
                    results.append({
                        "type": "attack_chain",
                        "ip": ip,
                        "scan_time": latest_scan["timestamp"],
                        "vuln_time": earliest_vuln["timestamp"],
                        "scan_tool": latest_scan["source_tool"],
                        "vuln_count": len(vuln_assets),
                        "vulnerabilities": [vuln["vulnerabilities"] for vuln in vuln_assets]
                    })
        
        logger.info(f"攻击链关联完成，找到 {len(results)} 个结果")
        return results
    
    def _cross_validate_nmap_zmap(self, data: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Nmap和Zmap结果对比
        
        :param data: 标准化数据
        :return: 关联结果
        """
        # 分别获取Nmap和Zmap结果
        nmap_assets = [asset for asset in data if asset["source_tool"] == "nmap"]
        zmap_assets = [asset for asset in data if asset["source_tool"] == "zmap"]
        
        results = []
        
        # 按IP和端口分组
        nmap_groups = {}
        for asset in nmap_assets:
            key = (asset["ip"], asset["port"])
            nmap_groups[key] = asset
        
        zmap_groups = {}
        for asset in zmap_assets:
            key = (asset["ip"], asset["port"])
            zmap_groups[key] = asset
        
        # 找到共同的资产
        common_keys = set(nmap_groups.keys()).intersection(set(zmap_groups.keys()))
        
        for key in common_keys:
            nmap_asset = nmap_groups[key]
            zmap_asset = zmap_groups[key]
            
            # 比较状态
            if nmap_asset["state"] != zmap_asset["state"]:
                results.append({
                    "type": "nmap_zmap_discrepancy",
                    "ip": key[0],
                    "port": key[1],
                    "nmap_state": nmap_asset["state"],
                    "zmap_state": zmap_asset["state"],
                    "nmap_time": nmap_asset["timestamp"],
                    "zmap_time": zmap_asset["timestamp"]
                })
        
        logger.info(f"Nmap/Zmap交叉验证完成，找到 {len(results)} 个不一致结果")
        return results
    
    def _cross_validate_nuclei_cve(self, data: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Nuclei验证的漏洞与CVE库关联
        
        :param data: 标准化数据
        :return: 关联结果
        """
        # 这里实现一个简单的CVE关联，实际需要连接CVE数据库
        nuclei_assets = [asset for asset in data if asset["source_tool"] == "nuclei"]
        
        results = []
        
        for asset in nuclei_assets:
            for vuln in asset["vulnerabilities"]:
                # 简单检查漏洞信息是否包含CVE
                if "CVE-" in vuln["cve"]:
                    results.append({
                        "type": "nuclei_cve_correlation",
                        "ip": asset["ip"],
                        "port": asset["port"],
                        "cve": vuln["cve"],
                        "severity": vuln["severity"],
                        "timestamp": asset["timestamp"]
                    })
        
        logger.info(f"Nuclei/CVE交叉验证完成，找到 {len(results)} 个关联结果")
        return results
    
    def add_custom_rule(self, rule_name: str, rule_function: callable, rule_type: str) -> None:
        """
        添加自定义关联规则
        
        :param rule_name: 规则名称
        :param rule_function: 规则函数
        :param rule_type: 规则类型 (spatial/temporal/cross_validation)
        """
        if rule_type == "spatial":
            self.spatial_rules[rule_name] = rule_function
        elif rule_type == "temporal":
            self.temporal_rules[rule_name] = rule_function
        elif rule_type == "cross_validation":
            self.cross_validation_rules[rule_name] = rule_function
        else:
            raise ValueError(f"无效的规则类型: {rule_type}")
        
        logger.info(f"自定义规则 {rule_name} 已添加，类型: {rule_type}")
