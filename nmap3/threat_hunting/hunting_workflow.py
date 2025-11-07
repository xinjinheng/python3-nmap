# -*- coding: utf-8 -*-
"""
威胁狩猎工作流模块 - 实现自定义狩猎规则和工作流
"""

import logging
import datetime
from typing import Dict, Any, List, Callable

logger = logging.getLogger(__name__)

class HuntingWorkflow:
    def __init__(self):
        """
        初始化威胁狩猎工作流
        """
        self.hunting_rules = {}
        self.workflows = {}
        
        logger.info("威胁狩猎工作流已初始化")
    
    def add_hunting_rule(self, rule_name: str, rule_function: Callable[[List[Dict[str, Any]]], List[Dict[str, Any]]]) -> None:
        """
        添加狩猎规则
        
        :param rule_name: 规则名称
        :param rule_function: 规则函数
        """
        self.hunting_rules[rule_name] = rule_function
        logger.info(f"狩猎规则 {rule_name} 已添加")
    
    def create_workflow(self, workflow_name: str, rules: List[str]) -> None:
        """
        创建工作流
        
        :param workflow_name: 工作流名称
        :param rules: 规则列表
        """
        # 验证规则是否存在
        for rule in rules:
            if rule not in self.hunting_rules:
                raise ValueError(f"规则 {rule} 不存在")
        
        self.workflows[workflow_name] = rules
        logger.info(f"工作流 {workflow_name} 已创建，包含规则: {rules}")
    
    def run_hunting(self, workflow_name: str, data: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        运行威胁狩猎
        
        :param workflow_name: 工作流名称
        :param data: 标准化数据
        :return: 狩猎结果
        """
        try:
            if workflow_name not in self.workflows:
                raise ValueError(f"工作流 {workflow_name} 不存在")
            
            workflow_rules = self.workflows[workflow_name]
            results = {}
            
            for rule in workflow_rules:
                rule_function = self.hunting_rules[rule]
                results[rule] = rule_function(data)
            
            # 生成狩猎报告
            report = self._generate_hunting_report(workflow_name, results)
            
            logger.info(f"威胁狩猎完成，工作流: {workflow_name}")
            return report
            
        except Exception as e:
            logger.error(f"威胁狩猎失败: {str(e)}")
            raise
    
    def run_custom_hunt(self, custom_rule: Callable[[List[Dict[str, Any]]], List[Dict[str, Any]]], data: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        运行自定义狩猎
        
        :param custom_rule: 自定义规则函数
        :param data: 标准化数据
        :return: 狩猎结果
        """
        try:
            results = custom_rule(data)
            
            report = self._generate_hunting_report("custom_hunt", {"custom_rule": results})
            
            logger.info("自定义威胁狩猎完成")
            return report
            
        except Exception as e:
            logger.error(f"自定义威胁狩猎失败: {str(e)}")
            raise
    
    def _generate_hunting_report(self, workflow_name: str, results: Dict[str, Any]) -> Dict[str, Any]:
        """
        生成狩猎报告
        
        :param workflow_name: 工作流名称
        :param results: 狩猎结果
        :return: 狩猎报告
        """
        report = {
            "workflow_name": workflow_name,
            "timestamp": int(datetime.datetime.now().timestamp()),
            "total_results": 0,
            "rule_results": {},
            "summary": ""
        }
        
        total = 0
        for rule, rule_results in results.items():
            count = len(rule_results)
            total += count
            report["rule_results"][rule] = {
                "count": count,
                "results": rule_results
            }
        
        report["total_results"] = total
        
        # 生成摘要
        summary = f"威胁狩猎工作流 {workflow_name} 已完成，共发现 {total} 个结果\n"
        for rule, rule_info in report["rule_results"].items():
            summary += f"- {rule}: {rule_info['count']} 个结果\n"
        
        report["summary"] = summary
        
        logger.info(f"狩猎报告已生成，共 {total} 个结果")
        return report
    
    def get_predefined_rules(self) -> List[str]:
        """
        获取预定义规则
        
        :return: 预定义规则列表
        """
        return list(self.hunting_rules.keys())
    
    def get_workflows(self) -> List[str]:
        """
        获取工作流
        
        :return: 工作流列表
        """
        return list(self.workflows.keys())
    
    # 预定义狩猎规则示例
    def predefined_rule_rdp_with_ms17_010(self, data: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        预定义规则: 过去24小时内，某IP开放3389端口且存在MS17-010漏洞
        
        :param data: 标准化数据
        :return: 匹配结果
        """
        results = []
        
        # 过去24小时
        twenty_four_hours_ago = int(datetime.datetime.now().timestamp()) - 86400
        
        # 按IP分组
        ip_groups = {}
        for asset in data:
            if asset["timestamp"] < twenty_four_hours_ago:
                continue
            
            ip = asset["ip"]
            if ip not in ip_groups:
                ip_groups[ip] = []
            ip_groups[ip].append(asset)
        
        for ip, assets in ip_groups.items():
            has_rdp = False
            has_ms17_010 = False
            
            for asset in assets:
                # 检查3389端口
                if asset["port"] == 3389 and asset["state"] == "open":
                    has_rdp = True
                
                # 检查MS17-010漏洞
                for vuln in asset["vulnerabilities"]:
                    if "MS17-010" in vuln["cve"]:
                        has_ms17_010 = True
            
            if has_rdp and has_ms17_010:
                results.append({
                    "ip": ip,
                    "has_rdp": has_rdp,
                    "has_ms17_010": has_ms17_010,
                    "timestamp": int(datetime.datetime.now().timestamp())
                })
        
        return results
    
    def predefined_rule_apache_struts2_vulnerability(self, data: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        预定义规则: 全网存在10+台相同版本的Apache Struts2
        
        :param data: 标准化数据
        :return: 匹配结果
        """
        results = []
        
        # 按服务和版本分组
        service_version_groups = {}
        for asset in data:
            service = asset["service"]
            version = asset["version"]
            
            if service == "http" and "struts" in asset.get("version", "").lower():
                key = (service, version)
                if key not in service_version_groups:
                    service_version_groups[key] = set()
                service_version_groups[key].add(asset["ip"])
        
        for (service, version), ips in service_version_groups.items():
            if len(ips) >= 10:
                results.append({
                    "service": service,
                    "version": version,
                    "ip_count": len(ips),
                    "ips": list(ips),
                    "timestamp": int(datetime.datetime.now().timestamp())
                })
        
        return results
