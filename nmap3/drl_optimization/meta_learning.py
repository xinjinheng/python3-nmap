# -*- coding: utf-8 -*-
"""
元学习模块 - 实现模型迁移和快速适配
"""

import logging
import numpy as np
import torch
from typing import Dict, Any, List, Tuple
from .agent import DDPGAgent
from .environment import ScanEnvironment

logger = logging.getLogger(__name__)

class MetaLearner:
    def __init__(self, base_agent: DDPGAgent, config: Dict[str, Any]):
        """
        初始化元学习器
        
        :param base_agent: 基础智能体
        :param config: 配置参数
        """
        self.base_agent = base_agent
        self.config = config
        
        # 元学习超参数
        self.inner_loop_steps = config.get("inner_loop_steps", 5)
        self.inner_loop_lr = config.get("inner_loop_lr", 0.01)
        self.meta_lr = config.get("meta_lr", 0.001)
        self.meta_batch_size = config.get("meta_batch_size", 4)
        
        # 创建元优化器
        self.meta_optimizer = torch.optim.Adam(
            list(self.base_agent.actor.parameters()) + 
            list(self.base_agent.critic.parameters()),
            lr=self.meta_lr
        )
        
        logger.info("元学习器已初始化")
    
    def meta_train(self, tasks: List[Dict[str, Any]], num_meta_episodes: int) -> Dict[str, Any]:
        """
        元训练
        
        :param tasks: 任务列表
        :param num_meta_episodes: 元训练回合数
        :return: 训练统计信息
        """
        logger.info(f"开始元训练，任务数: {len(tasks)}, 回合数: {num_meta_episodes}")
        
        meta_stats = {
            "meta_episodes": 0,
            "total_meta_loss": 0.0,
            "average_meta_loss": 0.0,
            "best_meta_loss": float("inf")
        }
        
        for meta_episode in range(num_meta_episodes):
            # 随机选择任务批次
            task_batch = np.random.choice(tasks, size=self.meta_batch_size, replace=False)
            
            meta_loss = 0.0
            
            for task in task_batch:
                # 保存原始参数
                original_actor_params = [param.clone() for param in self.base_agent.actor.parameters()]
                original_critic_params = [param.clone() for param in self.base_agent.critic.parameters()]
                
                # 创建任务环境
                env = ScanEnvironment(task["target_network"])
                
                # 内循环更新
                inner_loss = 0.0
                for inner_step in range(self.inner_loop_steps):
                    state = env.get_state()
                    action = self.base_agent.act(self.base_agent._state_to_array(state))
                    next_state, reward, done, info = env.step(action)
                    
                    # 转换为数组
                    state_array = self.base_agent._state_to_array(state)
                    next_state_array = self.base_agent._state_to_array(next_state)
                    action_array = np.array([
                        action["scan_rate"],
                        self.base_agent.port_order_options.index(action["port_order"]),
                        self.base_agent.probe_type_options.index(action["probe_type"]),
                        action["time_window"]
                    ])
                    
                    # 手动执行学习步骤
                    loss = self._inner_step_learn(state_array, action_array, reward, next_state_array, done)
                    inner_loss += loss
                
                # 计算元损失（在新任务上的性能）
                meta_reward = self._evaluate_adapted_model(env)
                meta_loss += -meta_reward  # 最大化奖励相当于最小化负奖励
                
                # 恢复原始参数
                for param, original_param in zip(self.base_agent.actor.parameters(), original_actor_params):
                    param.data.copy_(original_param)
                for param, original_param in zip(self.base_agent.critic.parameters(), original_critic_params):
                    param.data.copy_(original_param)
            
            # 元更新
            self.meta_optimizer.zero_grad()
            meta_loss.backward()
            self.meta_optimizer.step()
            
            # 更新统计信息
            meta_stats["meta_episodes"] += 1
            meta_stats["total_meta_loss"] += meta_loss.item()
            meta_stats["average_meta_loss"] = meta_stats["total_meta_loss"] / meta_stats["meta_episodes"]
            
            # 更新最佳损失
            if meta_loss.item() < meta_stats["best_meta_loss"]:
                meta_stats["best_meta_loss"] = meta_loss.item()
                self.base_agent.save_model(self.config["meta_model_save_path"])
                logger.info(f"新的最佳元损失: {meta_loss.item():.2f}, 模型已保存")
            
            logger.info(f"元回合 {meta_episode+1} 完成，元损失: {meta_loss.item():.2f}, 平均元损失: {meta_stats['average_meta_loss']:.2f}")
        
        logger.info("元训练完成")
        return meta_stats
    
    def _inner_step_learn(self, state: np.ndarray, action: np.ndarray, reward: float, next_state: np.ndarray, done: bool) -> torch.Tensor:
        """
        内循环学习步骤
        
        :param state: 状态
        :param action: 动作
        :param reward: 奖励
        :param next_state: 下一个状态
        :param done: 是否结束
        :return: 损失
        """
        # 转换为张量
        state_tensor = torch.FloatTensor(state).unsqueeze(0)
        action_tensor = torch.FloatTensor(action).unsqueeze(0)
        reward_tensor = torch.FloatTensor([reward]).unsqueeze(1)
        next_state_tensor = torch.FloatTensor(next_state).unsqueeze(0)
        done_tensor = torch.FloatTensor([done]).unsqueeze(1)
        
        # 计算目标动作
        target_actions = self.base_agent.target_actor(next_state_tensor)
        
        # 计算目标Q值
        target_q = self.base_agent.target_critic(next_state_tensor, target_actions)
        target_q = reward_tensor + self.base_agent.gamma * target_q * (1 - done_tensor)
        
        # 计算当前Q值
        current_q = self.base_agent.critic(state_tensor, action_tensor)
        
        # 计算Critic损失
        critic_loss = torch.nn.MSELoss()(current_q, target_q.detach())
        
        # 更新Critic
        self.base_agent.critic_optimizer.zero_grad()
        critic_loss.backward()
        self.base_agent.critic_optimizer.step()
        
        # 计算Actor损失
        actor_actions = self.base_agent.actor(state_tensor)
        actor_loss = -self.base_agent.critic(state_tensor, actor_actions).mean()
        
        # 更新Actor
        self.base_agent.actor_optimizer.zero_grad()
        actor_loss.backward()
        self.base_agent.actor_optimizer.step()
        
        # 软更新目标网络
        self.base_agent._soft_update(self.base_agent.actor, self.base_agent.target_actor)
        self.base_agent._soft_update(self.base_agent.critic, self.base_agent.target_critic)
        
        return critic_loss + actor_loss
    
    def _evaluate_adapted_model(self, env: ScanEnvironment, num_steps: int = 50) -> float:
        """
        评估适配后的模型
        
        :param env: 环境
        :param num_steps: 评估步数
        :return: 平均奖励
        """
        total_reward = 0.0
        state = env.reset()
        
        for step in range(num_steps):
            action = self.base_agent.act(self.base_agent._state_to_array(state), add_noise=False)
            next_state, reward, done, info = env.step(action)
            total_reward += reward
            state = next_state
            
            if done:
                break
        
        return total_reward / num_steps
    
    def adapt(self, new_task: Dict[str, Any], num_samples: int = 50) -> DDPGAgent:
        """
        适配到新任务
        
        :param new_task: 新任务
        :param num_samples: 样本数量
        :return: 适配后的智能体
        """
        logger.info(f"开始适配新任务，样本数: {num_samples}")
        
        # 创建新的智能体（复制基础智能体）
        adapted_agent = DDPGAgent(
            self.base_agent.state_dim,
            self.base_agent.action_dim,
            self.base_agent.config
        )
        
        # 加载基础智能体的参数
        adapted_agent.load_state_dict(self.base_agent.state_dict())
        
        # 创建新任务环境
        env = ScanEnvironment(new_task["target_network"])
        
        # 执行少量更新以适配新任务
        for step in range(num_samples):
            state = env.get_state()
            action = adapted_agent.act(adapted_agent._state_to_array(state))
            next_state, reward, done, info = env.step(action)
            
            # 更新智能体
            adapted_agent.step(state, action, reward, next_state, done)
            
            if done:
                env.reset()
        
        logger.info(f"新任务适配完成，使用了 {num_samples} 个样本")
        return adapted_agent
    
    def save_meta_model(self, filename: str) -> None:
        """
        保存元模型
        
        :param filename: 文件名
        """
        self.base_agent.save_model(filename)
        logger.info(f"元模型已保存到: {filename}")
    
    def load_meta_model(self, filename: str) -> None:
        """
        加载元模型
        
        :param filename: 文件名
        """
        self.base_agent.load_model(filename)
        logger.info(f"元模型已从: {filename} 加载")
