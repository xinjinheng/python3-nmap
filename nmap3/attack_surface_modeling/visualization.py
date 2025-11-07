# -*- coding: utf-8 -*-
"""
可视化模块 - 生成动态风险热力图和交互式攻击面图谱
"""

import logging
import json
import networkx as nx
import matplotlib.pyplot as plt
from typing import Dict, List, Any

logger = logging.getLogger(__name__)

class AttackSurfaceVisualizer:
    def __init__(self):
        """
        初始化可视化模块
        """
        pass
    
    def generate_risk_heatmap(self, assets: List[Dict[str, Any]], output_file: str = None) -> None:
        """
        生成风险热力图
        
        :param assets: 资产列表
        :param output_file: 输出文件路径
        """
        try:
            # 准备数据
            ip_list = [asset["ip"] for asset in assets]
            risk_scores = [asset.get("risk_score", 0.0) for asset in assets]
            
            # 创建热力图
            plt.figure(figsize=(12, 8))
            
            # 使用散点图模拟热力图效果
            plt.scatter(range(len(ip_list)), risk_scores, s=100, c=risk_scores, cmap="RdYlGn_r", alpha=0.7)
            
            # 设置标签
            plt.xticks(range(len(ip_list)), ip_list, rotation=45, ha="right")
            plt.yticks(range(0, 110, 10))
            
            plt.xlabel("资产IP")
            plt.ylabel("风险评分 (0-100)")
            plt.title("网络资产风险热力图")
            plt.colorbar(label="风险评分")
            plt.tight_layout()
            
            if output_file:
                plt.savefig(output_file, dpi=300, bbox_inches="tight")
                logger.info(f"风险热力图已保存到: {output_file}")
            else:
                plt.show()
                
        except Exception as e:
            logger.error(f"生成风险热力图失败: {str(e)}")
            raise
    
    def generate_attack_graph(self, attack_paths: List[Dict[str, Any]], output_file: str = None) -> nx.DiGraph:
        """
        生成攻击路径图
        
        :param attack_paths: 攻击路径数据
        :param output_file: 输出文件路径
        :return: 攻击图
        """
        try:
            G = nx.DiGraph()
            
            # 添加节点和边
            for path in attack_paths:
                ip = path.get("ip", "")
                port = path.get("port", 0)
                service = path.get("service", "")
                version = path.get("version", "")
                cve_id = path.get("cve_id", "")
                
                if not ip or not port or not service:
                    continue
                    
                # 资产节点
                asset_node = f"Asset:{ip}"
                G.add_node(asset_node, type="asset", label=ip)
                
                # 端口节点
                port_node = f"Port:{ip}:{port}"
                G.add_node(port_node, type="port", label=f"Port {port}")
                G.add_edge(asset_node, port_node, label="HAS_PORT")
                
                # 服务节点
                service_node = f"Service:{ip}:{port}:{service}"
                service_label = f"{service} {version}" if version else service
                G.add_node(service_node, type="service", label=service_label)
                G.add_edge(port_node, service_node, label="RUNS_SERVICE")
                
                # CVE节点
                if cve_id:
                    cve_node = f"CVE:{cve_id}"
                    G.add_node(cve_node, type="cve", label=cve_id)
                    G.add_edge(service_node, cve_node, label="VULNERABLE_TO")
            
            # 可视化
            plt.figure(figsize=(15, 10))
            
            # 使用弹簧布局
            pos = nx.spring_layout(G, k=0.5, iterations=50)
            
            # 按节点类型设置颜色
            node_colors = []
            for node, data in G.nodes(data=True):
                node_type = data.get("type", "")
                if node_type == "asset":
                    node_colors.append("#2E86AB")
                elif node_type == "port":
                    node_colors.append("#F2BC94")
                elif node_type == "service":
                    node_colors.append("#77BFA3")
                elif node_type == "cve":
                    node_colors.append("#D84727")
                else:
                    node_colors.append("#999999")
            
            # 绘制节点
            nx.draw_networkx_nodes(G, pos, node_color=node_colors, node_size=1500, alpha=0.8)
            
            # 绘制边
            nx.draw_networkx_edges(G, pos, arrowstyle="->", arrowsize=20, edge_color="#555555", width=1.5)
            
            # 绘制标签
            node_labels = nx.get_node_attributes(G, "label")
            nx.draw_networkx_labels(G, pos, labels=node_labels, font_size=10, font_weight="bold")
            
            # 绘制边标签
            edge_labels = nx.get_edge_attributes(G, "label")
            nx.draw_networkx_edge_labels(G, pos, edge_labels=edge_labels, font_size=8, font_color="#333333")
            
            plt.title("网络攻击面图谱")
            plt.axis("off")
            plt.tight_layout()
            
            if output_file:
                plt.savefig(output_file, dpi=300, bbox_inches="tight")
                logger.info(f"攻击面图谱已保存到: {output_file}")
            else:
                plt.show()
                
            return G
            
        except Exception as e:
            logger.error(f"生成攻击面图谱失败: {str(e)}")
            raise
    
    def export_graph_to_json(self, graph: nx.DiGraph, output_file: str) -> None:
        """
        将攻击图导出为JSON格式
        
        :param graph: 攻击图
        :param output_file: 输出文件路径
        """
        try:
            # 转换为JSON格式
            graph_data = {
                "nodes": [],
                "edges": []
            }
            
            for node, data in graph.nodes(data=True):
                graph_data["nodes"].append({
                    "id": node,
                    "type": data.get("type", ""),
                    "label": data.get("label", "")
                })
            
            for u, v, data in graph.edges(data=True):
                graph_data["edges"].append({
                    "source": u,
                    "target": v,
                    "label": data.get("label", "")
                })
            
            with open(output_file, "w", encoding="utf-8") as f:
                json.dump(graph_data, f, ensure_ascii=False, indent=2)
                
            logger.info(f"攻击图已导出为JSON: {output_file}")
            
        except Exception as e:
            logger.error(f"导出攻击图失败: {str(e)}")
            raise
    
    def generate_risk_trend_chart(self, historical_data: List[Dict[str, Any]], output_file: str = None) -> None:
        """
        生成风险趋势图
        
        :param historical_data: 历史风险数据
        :param output_file: 输出文件路径
        """
        try:
            # 准备数据
            timestamps = [data["timestamp"] for data in historical_data]
            avg_risk_scores = [data["avg_risk_score"] for data in historical_data]
            total_vulnerabilities = [data["total_vulnerabilities"] for data in historical_data]
            
            # 创建双轴图
            fig, ax1 = plt.subplots(figsize=(12, 8))
            
            # 平均风险评分
            color = "#2E86AB"
            ax1.set_xlabel("时间")
            ax1.set_ylabel("平均风险评分", color=color)
            ax1.plot(timestamps, avg_risk_scores, color=color, linewidth=2, marker="o")
            ax1.tick_params(axis="y", labelcolor=color)
            
            # 总漏洞数
            ax2 = ax1.twinx()
            color = "#D84727"
            ax2.set_ylabel("总漏洞数", color=color)
            ax2.plot(timestamps, total_vulnerabilities, color=color, linewidth=2, marker="s")
            ax2.tick_params(axis="y", labelcolor=color)
            
            # 设置标题和格式
            plt.title("网络风险趋势分析")
            plt.xticks(rotation=45, ha="right")
            fig.tight_layout()
            
            if output_file:
                plt.savefig(output_file, dpi=300, bbox_inches="tight")
                logger.info(f"风险趋势图已保存到: {output_file}")
            else:
                plt.show()
                
        except Exception as e:
            logger.error(f"生成风险趋势图失败: {str(e)}")
            raise
