# -*- coding: utf-8 -*-
"""
任务调度模块 - 实现分布式扫描任务的智能调度
"""

import logging
import random
import time
from typing import Dict, Any, List, Tuple

logger = logging.getLogger(__name__)

class TaskScheduler:
    def __init__(self):
        """
        初始化任务调度器
        """
        self.pending_tasks = []  # 待处理任务列表
        self.running_tasks = {}  # 正在处理的任务 {task_id: node_id}
        self.completed_tasks = []  # 已完成任务列表
        self.node_status = {}  # 节点状态 {node_id: status_info}
        self.task_shards = {}  # 任务分片 {task_id: [shard1, shard2, ...]}
    
    def add_task(self, task_id: str, task_data: Dict[str, Any]) -> bool:
        """
        添加新任务到调度器
        
        :param task_id: 任务ID
        :param task_data: 任务数据
        :return: 添加是否成功
        """
        try:
            # 生成任务分片
            shards = self._generate_task_shards(task_id, task_data)
            self.task_shards[task_id] = shards
            
            # 添加到待处理任务列表
            task = {
                "task_id": task_id,
                "task_data": task_data,
                "shards": shards.copy(),
                "priority": task_data.get("priority", 1),
                "created_time": time.time()
            }
            self.pending_tasks.append(task)
            
            # 按优先级排序
            self.pending_tasks.sort(key=lambda x: x["priority"], reverse=True)
            
            logger.info(f"任务添加成功: {task_id}, 生成 {len(shards)} 个分片")
            return True
            
        except Exception as e:
            logger.error(f"任务添加失败: {str(e)}")
            return False
    
    def _generate_task_shards(self, task_id: str, task_data: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        生成任务分片
        
        :param task_id: 任务ID
        :param task_data: 任务数据
        :return: 任务分片列表
        """
        shards = []
        
        # 获取目标范围
        targets = task_data.get("targets", [])
        ports = task_data.get("ports", "1-1000")
        scan_type = task_data.get("scan_type", "tcp")
        
        # 简单的分片策略：按目标IP分割
        for i, target in enumerate(targets):
            shard = {
                "shard_id": f"{task_id}-shard-{i}",
                "task_id": task_id,
                "target": target,
                "ports": ports,
                "scan_type": scan_type,
                "status": "pending",
                "assigned_node": None,
                "start_time": None,
                "end_time": None
            }
            shards.append(shard)
        
        return shards
    
    def update_node_status(self, node_id: str, status: Dict[str, Any]) -> bool:
        """
        更新节点状态
        
        :param node_id: 节点ID
        :param status: 节点状态信息
        :return: 更新是否成功
        """
        try:
            # 确保状态包含必要字段
            required_fields = ["cpu_usage", "bandwidth_usage", "reputation", "geolocation", "capabilities"]
            for field in required_fields:
                if field not in status:
                    status[field] = 0.0 if field in ["cpu_usage", "bandwidth_usage", "reputation"] else ""
            
            self.node_status[node_id] = status
            logger.info(f"节点状态更新成功: {node_id}")
            return True
            
        except Exception as e:
            logger.error(f"节点状态更新失败: {str(e)}")
            return False
    
    def schedule_tasks(self) -> List[Tuple[str, str]]:
        """
        执行任务调度
        
        :return: 分配的任务列表 [(node_id, shard_id)]
        """
        assigned_tasks = []
        
        try:
            # 获取可用节点（负载低于阈值）
            available_nodes = [node_id for node_id, status in self.node_status.items()
                             if status["cpu_usage"] < 80 and status["bandwidth_usage"] < 80]
            
            if not available_nodes:
                logger.info("没有可用节点")
                return assigned_tasks
            
            # 遍历待处理任务
            for task in self.pending_tasks:
                if not task["shards"]:
                    continue  # 所有分片已分配
                
                # 为任务分配分片
                for shard in task["shards"]:
                    if shard["status"] != "pending":
                        continue
                    
                # 选择最合适的节点
                selected_node = self._select_best_node(available_nodes, task, shard)
                if selected_node:
                    # 更新分片状态
                    shard["status"] = "running"
                    shard["assigned_node"] = selected_node
                    shard["start_time"] = time.time()
                    
                    # 添加到正在处理的任务
                    if task["task_id"] not in self.running_tasks:
                        self.running_tasks[task["task_id"]] = []
                    self.running_tasks[task["task_id"]].append(selected_node)
                    
                    # 记录分配结果
                    assigned_tasks.append((selected_node, shard["shard_id"]))
                    logger.info(f"任务分片分配成功: {shard["shard_id"]} -> {selected_node}")
            
            return assigned_tasks
            
        except Exception as e:
            logger.error(f"任务调度失败: {str(e)}")
            return assigned_tasks
    
    def _select_best_node(self, available_nodes: List[str], task: Dict[str, Any], shard: Dict[str, Any]) -> str:
        """
        选择最合适的节点
        
        :param available_nodes: 可用节点列表
        :param task: 任务信息
        :param shard: 任务分片信息
        :return: 选中的节点ID
        """
        if not available_nodes:
            return None
        
        # 计算每个节点的得分
        node_scores = {}
        for node_id in available_nodes:
            status = self.node_status[node_id]
            
            # 信誉值权重 (30%)
            reputation_score = status["reputation"] * 0.3
            
            # 负载权重 (25%)
            load_score = (100 - status["cpu_usage"]) * 0.15 + (100 - status["bandwidth_usage"]) * 0.1
            
            # 地理位置权重 (20%) - 简单模拟
            geo_score = 80  # 默认得分
            
            # 能力匹配权重 (25%)
            capabilities = status["capabilities"]
            capability_score = 0
            if "tcp" in capabilities and "tcp" in shard["scan_type"]:
                capability_score += 50
            if "udp" in capabilities and "udp" in shard["scan_type"]:
                capability_score += 50
            
            # 总得分
            total_score = reputation_score + load_score + geo_score + capability_score
            node_scores[node_id] = total_score
        
        # 选择得分最高的节点
        best_node = max(node_scores.items(), key=lambda x: x[1])[0]
        return best_node
    
    def get_task_for_node(self, node_id: str) -> Dict[str, Any]:
        """
        为特定节点获取任务
        
        :param node_id: 节点ID
        :return: 任务信息
        """
        try:
            # 执行调度
            assigned_tasks = self.schedule_tasks()
            
            # 查找分配给该节点的任务
            for node, shard_id in assigned_tasks:
                if node == node_id:
                    # 查找分片信息
                    for task in self.pending_tasks:
                        for shard in task["shards"]:
                            if shard["shard_id"] == shard_id:
                                return shard
            
            return None
            
        except Exception as e:
            logger.error(f"获取节点任务失败: {str(e)}")
            return None
    
    def mark_task_completed(self, node_id: str, shard_id: str, result: Dict[str, Any]) -> bool:
        """
        标记任务分片为完成
        
        :param node_id: 节点ID
        :param shard_id: 分片ID
        :param result: 扫描结果
        :return: 标记是否成功
        """
        try:
            # 查找任务分片
            found = False
            for task in self.pending_tasks:
                for shard in task["shards"]:
                    if shard["shard_id"] == shard_id:
                        # 更新分片状态
                        shard["status"] = "completed"
                        shard["end_time"] = time.time()
                        shard["result"] = result
                        
                        # 检查任务是否全部完成
                        all_completed = all(s["status"] == "completed" for s in task["shards"])
                        if all_completed:
                            # 移动到已完成任务列表
                            self.completed_tasks.append(task)
                            self.pending_tasks.remove(task)
                            
                            # 从正在处理的任务中移除
                            if task["task_id"] in self.running_tasks:
                                del self.running_tasks[task["task_id"]]
                        
                        found = True
                        break
                if found:
                    break
            
            if found:
                logger.info(f"任务分片完成: {shard_id}")
                return True
            else:
                logger.error(f"未找到任务分片: {shard_id}")
                return False
            
        except Exception as e:
            logger.error(f"标记任务完成失败: {str(e)}")
            return False
