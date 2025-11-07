# -*- coding: utf-8 -*-
"""
DDPG智能体模块 - 实现深度确定性策略梯度算法
"""

import torch
import torch.nn as nn
import torch.optim as optim
import numpy as np
from collections import deque
import random
from typing import Dict, Any, Tuple

class OUNoise:
    """
    Ornstein-Uhlenbeck噪声生成器
    """
    def __init__(self, action_dim: int, scale: float = 0.1, mu: float = 0, theta: float = 0.15, sigma: float = 0.2):
        self.action_dim = action_dim
        self.scale = scale
        self.mu = mu
        self.theta = theta
        self.sigma = sigma
        self.state = np.ones(self.action_dim) * self.mu
        self.reset()
    
    def reset(self) -> None:
        """
        重置噪声状态
        """
        self.state = np.ones(self.action_dim) * self.mu
    
    def sample(self) -> np.ndarray:
        """
        生成噪声样本
        
        :return: 噪声样本
        """
        x = self.state
        dx = self.theta * (self.mu - x) + self.sigma * np.random.randn(len(x))
        self.state = x + dx
        return self.state * self.scale

class Actor(nn.Module):
    """
    策略网络 - 生成动作
    """
    def __init__(self, state_dim: int, action_dim: int):
        super(Actor, self).__init__()
        self.fc1 = nn.Linear(state_dim, 64)
        self.fc2 = nn.Linear(64, 64)
        self.fc3 = nn.Linear(64, action_dim)
    
    def forward(self, state: torch.Tensor) -> torch.Tensor:
        """
        前向传播
        
        :param state: 状态张量
        :return: 动作张量
        """
        x = torch.relu(self.fc1(state))
        x = torch.relu(self.fc2(x))
        x = self.fc3(x)
        
        # 将输出缩放到适当范围
        scan_rate = (torch.tanh(x[:, 0]) + 1) / 2 * 990 + 10  # 10-1000 包/秒
        port_order_idx = (torch.tanh(x[:, 1]) + 1) / 2 * 2  # 0-2
        probe_type_idx = (torch.tanh(x[:, 2]) + 1) / 2 * 4  # 0-4
        time_window = (torch.tanh(x[:, 3]) + 1) / 2 * 23  # 0-23 小时
        
        return torch.stack([scan_rate, port_order_idx, probe_type_idx, time_window], dim=1)

class Critic(nn.Module):
    """
    值网络 - 评估动作价值
    """
    def __init__(self, state_dim: int, action_dim: int):
        super(Critic, self).__init__()
        self.fc1 = nn.Linear(state_dim + action_dim, 64)
        self.fc2 = nn.Linear(64, 64)
        self.fc3 = nn.Linear(64, 1)
    
    def forward(self, state: torch.Tensor, action: torch.Tensor) -> torch.Tensor:
        """
        前向传播
        
        :param state: 状态张量
        :param action: 动作张量
        :return: Q值张量
        """
        x = torch.cat([state, action], dim=1)
        x = torch.relu(self.fc1(x))
        x = torch.relu(self.fc2(x))
        x = self.fc3(x)
        return x

class ReplayBuffer:
    """
    经验回放缓冲区
    """
    def __init__(self, max_size: int):
        self.buffer = deque(maxlen=max_size)
    
    def add(self, state: np.ndarray, action: np.ndarray, reward: float, next_state: np.ndarray, done: bool) -> None:
        """
        添加经验
        
        :param state: 状态
        :param action: 动作
        :param reward: 奖励
        :param next_state: 下一个状态
        :param done: 是否结束
        """
        self.buffer.append((state, action, reward, next_state, done))
    
    def sample(self, batch_size: int) -> Tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
        """
        采样经验
        
        :param batch_size: 批量大小
        :return: 采样的经验
        """
        batch = random.sample(self.buffer, batch_size)
        states, actions, rewards, next_states, dones = zip(*batch)
        return np.array(states), np.array(actions), np.array(rewards), np.array(next_states), np.array(dones)
    
    def __len__(self) -> int:
        """
        获取缓冲区大小
        
        :return: 缓冲区大小
        """
        return len(self.buffer)

class DDPGAgent:
    """
    DDPG智能体
    """
    def __init__(self, state_dim: int, action_dim: int, config: Dict[str, Any]):
        """
        初始化智能体
        
        :param state_dim: 状态维度
        :param action_dim: 动作维度
        :param config: 配置参数
        """
        self.state_dim = state_dim
        self.action_dim = action_dim
        self.config = config
        
        # 策略网络
        self.actor = Actor(state_dim, action_dim)
        self.target_actor = Actor(state_dim, action_dim)
        self.target_actor.load_state_dict(self.actor.state_dict())
        self.actor_optimizer = optim.Adam(self.actor.parameters(), lr=config["actor_lr"])
        
        # 值网络
        self.critic = Critic(state_dim, action_dim)
        self.target_critic = Critic(state_dim, action_dim)
        self.target_critic.load_state_dict(self.critic.state_dict())
        self.critic_optimizer = optim.Adam(self.critic.parameters(), lr=config["critic_lr"])
        
        # 经验回放缓冲区
        self.replay_buffer = ReplayBuffer(config["buffer_size"])
        
        # 噪声生成器
        self.noise = OUNoise(action_dim, config["noise_scale"])
        
        # 超参数
        self.gamma = config["gamma"]
        self.tau = config["tau"]
        self.batch_size = config["batch_size"]
        
        # 动作选项映射
        self.port_order_options = ["random", "topological", "sequential"]
        self.probe_type_options = ["SYN", "FIN", "ACK", "XMAS", "NULL"]
    
    def act(self, state: np.ndarray, add_noise: bool = True) -> Dict[str, Any]:
        """
        根据状态选择动作
        
        :param state: 状态
        :param add_noise: 是否添加噪声
        :return: 动作
        """
        state_tensor = torch.FloatTensor(state).unsqueeze(0)
        action_tensor = self.actor(state_tensor).detach().numpy()[0]
        
        if add_noise:
            action_tensor += self.noise.sample()
        
        # 转换为环境可接受的动作格式
        action_dict = {
            "scan_rate": max(10, min(1000, action_tensor[0])),
            "port_order": self.port_order_options[round(action_tensor[1]) % 3],
            "probe_type": self.probe_type_options[round(action_tensor[2]) % 5],
            "time_window": max(0, min(23, action_tensor[3]))
        }
        
        return action_dict
    
    def step(self, state: Dict[str, Any], action: Dict[str, Any], reward: float, next_state: Dict[str, Any], done: bool) -> None:
        """
        执行动作并学习
        
        :param state: 当前状态
        :param action: 动作
        :param reward: 奖励
        :param next_state: 下一个状态
        :param done: 是否结束
        """
        # 将状态转换为数组
        state_array = self._state_to_array(state)
        next_state_array = self._state_to_array(next_state)
        
        # 将动作转换为数组
        action_array = np.array([
            action["scan_rate"],
            self.port_order_options.index(action["port_order"]),
            self.probe_type_options.index(action["probe_type"]),
            action["time_window"]
        ])
        
        # 添加到经验回放缓冲区
        self.replay_buffer.add(state_array, action_array, reward, next_state_array, done)
        
        # 如果缓冲区足够大，开始学习
        if len(self.replay_buffer) > self.batch_size:
            self.learn()
    
    def learn(self) -> None:
        """
        学习过程
        """
        # 采样经验
        states, actions, rewards, next_states, dones = self.replay_buffer.sample(self.batch_size)
        
        # 转换为张量
        states_tensor = torch.FloatTensor(states)
        actions_tensor = torch.FloatTensor(actions)
        rewards_tensor = torch.FloatTensor(rewards).unsqueeze(1)
        next_states_tensor = torch.FloatTensor(next_states)
        dones_tensor = torch.FloatTensor(dones).unsqueeze(1)
        
        # 计算目标动作
        target_actions = self.target_actor(next_states_tensor)
        
        # 计算目标Q值
        target_q = self.target_critic(next_states_tensor, target_actions)
        target_q = rewards_tensor + self.gamma * target_q * (1 - dones_tensor)
        
        # 计算当前Q值
        current_q = self.critic(states_tensor, actions_tensor)
        
        # 计算Critic损失并更新
        critic_loss = nn.MSELoss()(current_q, target_q.detach())
        self.critic_optimizer.zero_grad()
        critic_loss.backward()
        self.critic_optimizer.step()
        
        # 计算Actor损失并更新
        actor_actions = self.actor(states_tensor)
        actor_loss = -self.critic(states_tensor, actor_actions).mean()
        self.actor_optimizer.zero_grad()
        actor_loss.backward()
        self.actor_optimizer.step()
        
        # 软更新目标网络
        self._soft_update(self.actor, self.target_actor)
        self._soft_update(self.critic, self.target_critic)
    
    def _soft_update(self, local_model: nn.Module, target_model: nn.Module) -> None:
        """
        软更新目标网络
        
        :param local_model: 本地模型
        :param target_model: 目标模型
        """
        for local_param, target_param in zip(local_model.parameters(), target_model.parameters()):
            target_param.data.copy_(self.tau * local_param.data + (1.0 - self.tau) * target_param.data)
    
    def _state_to_array(self, state: Dict[str, Any]) -> np.ndarray:
        """
        将状态字典转换为数组
        
        :param state: 状态字典
        :return: 状态数组
        """
        return np.array([
            state["scan_progress"],
            state["response_rate"],
            state["avg_response_time"],
            state["anomaly_ratio"],
            state["cpu_usage"],
            state["bandwidth_usage"],
            state["intercept_count"],
            state["high_risk_ports_found"],
            state["vulnerabilities_found"]
        ])
    
    def save_model(self, filename: str) -> None:
        """
        保存模型
        
        :param filename: 文件名
        """
        torch.save({
            "actor_state_dict": self.actor.state_dict(),
            "critic_state_dict": self.critic.state_dict(),
            "target_actor_state_dict": self.target_actor.state_dict(),
            "target_critic_state_dict": self.target_critic.state_dict(),
            "actor_optimizer_state_dict": self.actor_optimizer.state_dict(),
            "critic_optimizer_state_dict": self.critic_optimizer.state_dict()
        }, filename)
    
    def load_model(self, filename: str) -> None:
        """
        加载模型
        
        :param filename: 文件名
        """
        checkpoint = torch.load(filename)
        self.actor.load_state_dict(checkpoint["actor_state_dict"])
        self.critic.load_state_dict(checkpoint["critic_state_dict"])
        self.target_actor.load_state_dict(checkpoint["target_actor_state_dict"])
        self.target_critic.load_state_dict(checkpoint["target_critic_state_dict"])
        self.actor_optimizer.load_state_dict(checkpoint["actor_optimizer_state_dict"])
        self.critic_optimizer.load_state_dict(checkpoint["critic_optimizer_state_dict"])
