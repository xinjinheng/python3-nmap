# -*- coding: utf-8 -*-
"""
知识图谱模块 - 使用Neo4j存储实体关系
"""

import logging
from typing import Dict, List, Any
from neo4j import GraphDatabase

logger = logging.getLogger(__name__)

class KnowledgeGraph:
    def __init__(self, uri: str, user: str, password: str):
        """
        初始化知识图谱连接
        
        :param uri: Neo4j URI
        :param user: 用户名
        :param password: 密码
        """
        self.driver = GraphDatabase.driver(uri, auth=(user, password))
        self._create_schema()
    
    def close(self) -> None:
        """
        关闭数据库连接
        """
        self.driver.close()
    
    def _create_schema(self) -> None:
        """
        创建知识图谱模式
        """
        with self.driver.session() as session:
            # 创建节点标签和索引
            session.run("CREATE CONSTRAINT IF NOT EXISTS FOR (a:Asset) REQUIRE a.ip IS UNIQUE")
            session.run("CREATE CONSTRAINT IF NOT EXISTS FOR (c:CVE) REQUIRE c.id IS UNIQUE")
            session.run("CREATE CONSTRAINT IF NOT EXISTS FOR (i:IOC) REQUIRE i.value IS UNIQUE")
            session.run("CREATE CONSTRAINT IF NOT EXISTS FOR (s:Service) REQUIRE s.name IS UNIQUE")
            session.run("CREATE CONSTRAINT IF NOT EXISTS FOR (p:Port) REQUIRE p.number IS UNIQUE")
    
    def add_asset(self, asset_data: Dict[str, Any]) -> None:
        """
        添加资产节点
        
        :param asset_data: 资产数据
        """
        with self.driver.session() as session:
            ip = asset_data.get("ip")
            if not ip:
                return
                
            # 创建资产节点
            session.run(
                "MERGE (a:Asset {ip: $ip}) "
                "SET a.hostname = $hostname, a.mac_address = $mac_address, a.state = $state",
                ip=ip,
                hostname=asset_data.get("hostname", []),
                mac_address=asset_data.get("mac_address", ""),
                state=asset_data.get("state", {})
            )
            
            # 添加OS信息
            for os in asset_data.get("os", []):
                session.run(
                    "MERGE (o:OS {name: $name}) "
                    "MERGE (a:Asset {ip: $ip}) "
                    "MERGE (a)-[:RUNS]->(o)",
                    name=os.get("name", "Unknown"),
                    ip=ip
                )
            
            # 添加端口和服务
            for port in asset_data.get("ports", []):
                port_num = port.get("port")
                protocol = port.get("protocol", "tcp")
                
                # 创建端口节点
                session.run(
                    "MERGE (p:Port {number: $port_num, protocol: $protocol}) "
                    "MERGE (a:Asset {ip: $ip}) "
                    "MERGE (a)-[:HAS_PORT]->(p)",
                    port_num=port_num,
                    protocol=protocol,
                    ip=ip
                )
                
                # 创建服务节点
                service = port.get("service", {})
                service_name = service.get("name", "Unknown")
                service_version = service.get("version", "")
                
                session.run(
                    "MERGE (s:Service {name: $name, version: $version}) "
                    "MERGE (p:Port {number: $port_num, protocol: $protocol}) "
                    "MERGE (p)-[:RUNS_SERVICE]->(s)",
                    name=service_name,
                    version=service_version,
                    port_num=port_num,
                    protocol=protocol
                )
                
                # 添加CPE信息
                for cpe in port.get("cpe", []):
                    cpe_value = cpe.get("cpe", "")
                    if cpe_value:
                        session.run(
                            "MERGE (c:CPE {value: $cpe_value}) "
                            "MERGE (s:Service {name: $name, version: $version}) "
                            "MERGE (s)-[:HAS_CPE]->(c)",
                            cpe_value=cpe_value,
                            name=service_name,
                            version=service_version
                        )
    
    def add_cve(self, cve_data: Dict[str, Any]) -> None:
        """
        添加CVE漏洞节点
        
        :param cve_data: CVE数据
        """
        with self.driver.session() as session:
            cve_id = cve_data.get("id", "")
            if not cve_id:
                return
                
            session.run(
                "MERGE (c:CVE {id: $cve_id}) "
                "SET c.description = $description, c.score = $score, c.severity = $severity, "
                "c.published_date = $published_date, c.last_modified_date = $last_modified_date",
                cve_id=cve_id,
                description=cve_data.get("description", ""),
                score=cve_data.get("score", 0.0),
                severity=cve_data.get("severity", ""),
                published_date=cve_data.get("published_date", ""),
                last_modified_date=cve_data.get("last_modified_date", "")
            )
            
            # 关联CPE
            for cpe in cve_data.get("cpes", []):
                session.run(
                    "MERGE (cve:CVE {id: $cve_id}) "
                    "MERGE (cpe_node:CPE {value: $cpe}) "
                    "MERGE (cve)-[:AFFECTS_CPE]->(cpe_node)",
                    cve_id=cve_id,
                    cpe=cpe
                )
    
    def add_ioc(self, ioc_data: Dict[str, Any]) -> None:
        """
        添加IOC节点
        
        :param ioc_data: IOC数据
        """
        with self.driver.session() as session:
            ioc_value = ioc_data.get("value", "")
            ioc_type = ioc_data.get("type", "")
            
            if not ioc_value or not ioc_type:
                return
                
            session.run(
                "MERGE (i:IOC {value: $value, type: $type}) "
                "SET i.source = $source, i.timestamp = $timestamp, i.description = $description",
                value=ioc_value,
                type=ioc_type,
                source=ioc_data.get("source", ""),
                timestamp=ioc_data.get("timestamp", ""),
                description=ioc_data.get("description", "")
            )
            
            # 关联资产
            if "ip" in ioc_data:
                session.run(
                    "MERGE (i:IOC {value: $value, type: $type}) "
                    "MERGE (a:Asset {ip: $ip}) "
                    "MERGE (a)-[:ASSOCIATED_WITH]->(i)",
                    value=ioc_value,
                    type=ioc_type,
                    ip=ioc_data["ip"]
                )
    
    def add_wappalyzer_data(self, wappalyzer_data: Dict[str, Any]) -> None:
        """
        添加Wappalyzer应用栈数据
        
        :param wappalyzer_data: Wappalyzer数据
        """
        with self.driver.session() as session:
            ip = wappalyzer_data.get("ip")
            if not ip:
                return
                
            for tech in wappalyzer_data.get("technologies", []):
                tech_name = tech.get("name", "")
                tech_version = tech.get("version", "")
                
                if tech_name:
                    session.run(
                        "MERGE (t:Technology {name: $name, version: $version}) "
                        "MERGE (a:Asset {ip: $ip}) "
                        "MERGE (a)-[:USES_TECHNOLOGY]->(t)",
                        name=tech_name,
                        version=tech_version,
                        ip=ip
                    )
    
    def find_vulnerable_assets(self, severity: str = "high") -> List[Dict[str, Any]]:
        """
        查找存在特定严重程度漏洞的资产
        
        :param severity: 漏洞严重程度 (low/medium/high/critical)
        :return: 脆弱资产列表
        """
        with self.driver.session() as session:
            result = session.run(
                "MATCH (a:Asset)-[:HAS_PORT]->(p:Port)-[:RUNS_SERVICE]->(s:Service)-[:HAS_CPE]->(cpe:CPE) "
                "MATCH (cve:CVE)-[:AFFECTS_CPE]->(cpe) "
                "WHERE cve.severity = $severity "
                "RETURN a.ip AS ip, s.name AS service, s.version AS version, cve.id AS cve_id, cve.score AS score",
                severity=severity.upper()
            )
            
            return [record.data() for record in result]
    
    def get_attack_path(self, start_ip: str) -> List[Dict[str, Any]]:
        """
        获取攻击路径
        
        :param start_ip: 起始IP
        :return: 攻击路径列表
        """
        with self.driver.session() as session:
            result = session.run(
                "MATCH path = (a:Asset {ip: $start_ip})-[:HAS_PORT]->(p:Port)-[:RUNS_SERVICE]->(s:Service) "
                "MATCH (s)-[:HAS_CPE]->(cpe:CPE) "
                "MATCH (cve:CVE)-[:AFFECTS_CPE]->(cpe) "
                "RETURN a.ip AS ip, p.number AS port, s.name AS service, s.version AS version, cve.id AS cve_id",
                start_ip=start_ip
            )
            
            return [record.data() for record in result]
