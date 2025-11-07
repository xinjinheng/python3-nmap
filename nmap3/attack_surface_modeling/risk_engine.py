# -*- coding: utf-8 -*-
"""
风险量化引擎 - 动态计算资产风险值
"""

import logging
from typing import Dict, List, Any

logger = logging.getLogger(__name__)

class RiskQuantificationEngine:
    def __init__(self):
        """
        初始化风险量化引擎
        """
        self.asset_weights = {
            "critical": 1.0,
            "high": 0.8,
            "medium": 0.5,
            "low": 0.2
        }
        
        self.exploit_weights = {
            "public_exp": 1.5,
            "no_exp": 1.0
        }
    
    def calculate_asset_risk(self, asset_data: Dict[str, Any], vulnerabilities: List[Dict[str, Any]]) -> float:
        """
        计算单个资产的风险值
        
        :param asset_data: 资产数据
        :param vulnerabilities: 漏洞列表
        :return: 风险值 (0-100)
        """
        if not vulnerabilities:
            return 0.0
            
        total_risk = 0.0
        
        for vuln in vulnerabilities:
            # CVSS评分 (0-10)
            cvss_score = vuln.get("score", 0.0)
            
            # 资产价值权重
            asset_value = asset_data.get("value", "medium")
            asset_weight = self.asset_weights.get(asset_value, 0.5)
            
            # 可利用性权重
            has_exp = vuln.get("has_exploit", False)
            exploit_weight = self.exploit_weights["public_exp"] if has_exp else self.exploit_weights["no_exp"]
            
            # 计算单个漏洞风险
            vuln_risk = (cvss_score / 10) * asset_weight * exploit_weight
            total_risk += vuln_risk
        
        # 归一化到0-100范围
        normalized_risk = min(total_risk * 10, 100.0)
        return round(normalized_risk, 2)
    
    def calculate_port_risk(self, port_data: Dict[str, Any], service_data: Dict[str, Any], vulnerabilities: List[Dict[str, Any]]) -> float:
        """
        计算单个端口的风险值
        
        :param port_data: 端口数据
        :param service_data: 服务数据
        :param vulnerabilities: 漏洞列表
        :return: 风险值 (0-100)
        """
        if not vulnerabilities:
            return 0.0
            
        total_risk = 0.0
        
        for vuln in vulnerabilities:
            cvss_score = vuln.get("score", 0.0)
            
            # 服务重要性权重
            service_name = service_data.get("name", "")
            service_weight = self._get_service_weight(service_name)
            
            # 可利用性权重
            has_exp = vuln.get("has_exploit", False)
            exploit_weight = self.exploit_weights["public_exp"] if has_exp else self.exploit_weights["no_exp"]
            
            vuln_risk = (cvss_score / 10) * service_weight * exploit_weight
            total_risk += vuln_risk
        
        normalized_risk = min(total_risk * 10, 100.0)
        return round(normalized_risk, 2)
    
    def get_top_risk_assets(self, assets: List[Dict[str, Any]], top_n: int = 10) -> List[Dict[str, Any]]:
        """
        获取TOP-N风险资产
        
        :param assets: 资产列表
        :param top_n: 数量
        :return: TOP-N风险资产
        """
        # 计算每个资产的风险值
        for asset in assets:
            vulnerabilities = asset.get("vulnerabilities", [])
            asset["risk_score"] = self.calculate_asset_risk(asset, vulnerabilities)
        
        # 按风险值降序排序
        sorted_assets = sorted(assets, key=lambda x: x["risk_score"], reverse=True)
        
        # 返回TOP-N
        return sorted_assets[:top_n]
    
    def get_top_risk_ports(self, ports: List[Dict[str, Any]], top_n: int = 10) -> List[Dict[str, Any]]:
        """
        获取TOP-N风险端口
        
        :param ports: 端口列表
        :param top_n: 数量
        :return: TOP-N风险端口
        """
        for port in ports:
            vulnerabilities = port.get("vulnerabilities", [])
            service_data = port.get("service", {})
            port["risk_score"] = self.calculate_port_risk(port, service_data, vulnerabilities)
        
        sorted_ports = sorted(ports, key=lambda x: x["risk_score"], reverse=True)
        return sorted_ports[:top_n]
    
    def _get_service_weight(self, service_name: str) -> float:
        """
        获取服务权重
        
        :param service_name: 服务名称
        :return: 权重值
        """
        critical_services = ["ssh", "rdp", "http", "https", "mysql", "postgresql", "smb", "ftp"]
        
        if service_name.lower() in critical_services:
            return 1.0
        elif service_name:
            return 0.7
        else:
            return 0.5
    
    def update_risk_model(self, new_weights: Dict[str, Any]) -> None:
        """
        更新风险模型权重
        
        :param new_weights: 新的权重配置
        """
        if "asset_weights" in new_weights:
            self.asset_weights.update(new_weights["asset_weights"])
            
        if "exploit_weights" in new_weights:
            self.exploit_weights.update(new_weights["exploit_weights"])
    
    def generate_risk_report(self, assets: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        生成风险报告
        
        :param assets: 资产列表
        :return: 风险报告
        """
        total_assets = len(assets)
        vulnerable_assets = sum(1 for asset in assets if asset.get("vulnerabilities", []))
        
        top_assets = self.get_top_risk_assets(assets, top_n=5)
        
        # 计算风险分布
        risk_distribution = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "none": 0
        }
        
        for asset in assets:
            risk = asset.get("risk_score", 0.0)
            
            if risk >= 70:
                risk_distribution["critical"] += 1
            elif risk >= 50:
                risk_distribution["high"] += 1
            elif risk >= 30:
                risk_distribution["medium"] += 1
            elif risk > 0:
                risk_distribution["low"] += 1
            else:
                risk_distribution["none"] += 1
        
        report = {
            "total_assets": total_assets,
            "vulnerable_assets": vulnerable_assets,
            "risk_distribution": risk_distribution,
            "top_risk_assets": top_assets,
            "generated_time": "2025-01-01T00:00:00Z"  # 实际应使用当前时间
        }
        
        return report
