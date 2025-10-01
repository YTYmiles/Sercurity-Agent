"""
""""""
MSS智能安全运营Agent - 日志模块
提供结构化日志记录，支持文件和控制台输出
"""

import logging
import logging.config
import os
import sys
from datetime import datetime
from typing import Dict, Any
import structlog
from structlog.stdlib import LoggerFactory
import json


class JSONFormatter(logging.Formatter):
    """JSON格式化器"""
    
    def format(self, record: logging.LogRecord) -> str:
        log_entry = {
            "timestamp": datetime.fromtimestamp(record.created).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            "module": record.module,
            "function": record.funcName,
            "line": record.lineno,
        }
        
        # 添加异常信息
        if record.exc_info:
            log_entry["exception"] = self.formatException(record.exc_info)
        
        # 添加自定义字段
        if hasattr(record, 'alert_id'):
            log_entry["alert_id"] = record.alert_id
        if hasattr(record, 'source_ip'):
            log_entry["source_ip"] = record.source_ip
        if hasattr(record, 'event_type'):
            log_entry["event_type"] = record.event_type
        if hasattr(record, 'kafka_offset'):
            log_entry["kafka_offset"] = record.kafka_offset
        if hasattr(record, 'processing_time'):
            log_entry["processing_time"] = record.processing_time
        
        return json.dumps(log_entry, ensure_ascii=False)


def setup_logging(
    log_level: str = "INFO",
    log_file: str = "./logs/mss-agent.log",
    enable_console: bool = True,
    enable_file: bool = True,
    enable_json: bool = False
) -> None:
    """
    设置日志配置
    
    Args:
        log_level: 日志级别
        log_file: 日志文件路径
        enable_console: 是否启用控制台输出
        enable_file: 是否启用文件输出
        enable_json: 是否使用JSON格式
    """
    
    # 确保日志目录存在
    log_dir = os.path.dirname(log_file)
    if log_dir and not os.path.exists(log_dir):
        os.makedirs(log_dir, exist_ok=True)
    
    # 配置structlog
    structlog.configure(
        processors=[
            structlog.stdlib.filter_by_level,
            structlog.stdlib.add_logger_name,
            structlog.stdlib.add_log_level,
            structlog.stdlib.PositionalArgumentsFormatter(),
            structlog.processors.TimeStamper(fmt="iso"),
            structlog.processors.StackInfoRenderer(),
            structlog.processors.format_exc_info,
            structlog.processors.UnicodeDecoder(),
            structlog.stdlib.ProcessorFormatter.wrap_for_formatter,
        ],
        context_class=dict,
        logger_factory=LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
        cache_logger_on_first_use=True,
    )
    
    # 配置handlers
    handlers = {}
    
    if enable_console:
        console_handler = {
            'class': 'logging.StreamHandler',
            'level': log_level,
            'stream': 'ext://sys.stdout',
        }
        
        if enable_json:
            console_handler['formatter'] = 'json'
        else:
            console_handler['formatter'] = 'standard'
        
        handlers['console'] = console_handler
    
    if enable_file:
        file_handler = {
            'class': 'logging.handlers.RotatingFileHandler',
            'level': log_level,
            'filename': log_file,
            'maxBytes': 50 * 1024 * 1024,  # 50MB
            'backupCount': 5,
            'encoding': 'utf-8',
        }
        
        if enable_json:
            file_handler['formatter'] = 'json'
        else:
            file_handler['formatter'] = 'detailed'
        
        handlers['file'] = file_handler
    
    # 配置formatters
    formatters = {
        'standard': {
            'format': '%(asctime)s [%(levelname)s] %(name)s: %(message)s',
            'datefmt': '%Y-%m-%d %H:%M:%S'
        },
        'detailed': {
            'format': '%(asctime)s [%(levelname)s] %(name)s:%(funcName)s:%(lineno)d - %(message)s',
            'datefmt': '%Y-%m-%d %H:%M:%S'
        },
        'json': {
            '()': JSONFormatter,
        }
    }
    
    # 日志配置字典
    logging_config = {
        'version': 1,
        'disable_existing_loggers': False,
        'formatters': formatters,
        'handlers': handlers,
        'loggers': {
            'app': {
                'level': log_level,
                'handlers': list(handlers.keys()),
                'propagate': False
            },
            'confluent_kafka': {
                'level': 'WARNING',
                'handlers': list(handlers.keys()),
                'propagate': False
            },
            'langchain': {
                'level': 'INFO',
                'handlers': list(handlers.keys()),
                'propagate': False
            },
            'uvicorn': {
                'level': 'INFO',
                'handlers': list(handlers.keys()),
                'propagate': False
            }
        },
        'root': {
            'level': log_level,
            'handlers': list(handlers.keys())
        }
    }
    
    # 应用配置
    logging.config.dictConfig(logging_config)


def get_logger(name: str) -> logging.Logger:
    """获取日志记录器"""
    return logging.getLogger(name)


def get_structured_logger(name: str) -> structlog.stdlib.BoundLogger:
    """获取结构化日志记录器"""
    return structlog.get_logger(name)


class AlertLogger:
    """告警处理专用日志记录器"""
    
    def __init__(self, logger_name: str = "app.alert"):
        self.logger = get_logger(logger_name)
        self.struct_logger = get_structured_logger(logger_name)
    
    def log_alert_received(self, alert_id: str, source_ip: str, event_type: str, 
                          kafka_offset: int = None) -> None:
        """记录告警接收"""
        extra = {
            'alert_id': alert_id,
            'source_ip': source_ip,
            'event_type': event_type
        }
        if kafka_offset is not None:
            extra['kafka_offset'] = kafka_offset
        
        self.logger.info(f"收到告警: {alert_id}", extra=extra)
        
        self.struct_logger.info(
            "Alert received",
            alert_id=alert_id,
            source_ip=source_ip,
            event_type=event_type,
            kafka_offset=kafka_offset
        )
    
    def log_processing_start(self, alert_id: str) -> None:
        """记录处理开始"""
        extra = {'alert_id': alert_id}
        self.logger.info(f"开始处理告警: {alert_id}", extra=extra)
    
    def log_processing_complete(self, alert_id: str, decision: str, 
                              processing_time: float) -> None:
        """记录处理完成"""
        extra = {
            'alert_id': alert_id,
            'processing_time': processing_time
        }
        self.logger.info(
            f"告警处理完成: {alert_id}, 决策: {decision}, 耗时: {processing_time:.2f}s",
            extra=extra
        )
        
        self.struct_logger.info(
            "Alert processing completed",
            alert_id=alert_id,
            decision=decision,
            processing_time=processing_time
        )
    
    def log_processing_error(self, alert_id: str, error: str, 
                           processing_time: float = None) -> None:
        """记录处理错误"""
        extra = {'alert_id': alert_id}
        if processing_time is not None:
            extra['processing_time'] = processing_time
        
        self.logger.error(f"告警处理失败: {alert_id}, 错误: {error}", extra=extra)
        
        self.struct_logger.error(
            "Alert processing failed",
            alert_id=alert_id,
            error=error,
            processing_time=processing_time
        )
    
    def log_tool_call(self, alert_id: str, tool_name: str, 
                     tool_input: Dict[str, Any], success: bool, 
                     execution_time: float = None) -> None:
        """记录工具调用"""
        extra = {'alert_id': alert_id}
        if execution_time is not None:
            extra['execution_time'] = execution_time
        
        status = "成功" if success else "失败"
        self.logger.info(
            f"工具调用{status}: {tool_name}, 告警: {alert_id}",
            extra=extra
        )
        
        self.struct_logger.info(
            "Tool execution",
            alert_id=alert_id,
            tool_name=tool_name,
            tool_input=tool_input,
            success=success,
            execution_time=execution_time
        )
    
    def log_firewall_action(self, alert_id: str, action: str, target_ip: str, 
                          success: bool, response_time: float = None) -> None:
        """记录防火墙操作"""
        extra = {
            'alert_id': alert_id,
            'target_ip': target_ip
        }
        if response_time is not None:
            extra['response_time'] = response_time
        
        status = "成功" if success else "失败"
        self.logger.info(
            f"防火墙操作{status}: {action} {target_ip}, 告警: {alert_id}",
            extra=extra
        )
        
        self.struct_logger.info(
            "Firewall action",
            alert_id=alert_id,
            action=action,
            target_ip=target_ip,
            success=success,
            response_time=response_time
        )


class KafkaLogger:
    """Kafka相关日志记录器"""
    
    def __init__(self, logger_name: str = "app.kafka"):
        self.logger = get_logger(logger_name)
        self.struct_logger = get_structured_logger(logger_name)
    
    def log_consumer_start(self, topic: str, group_id: str) -> None:
        """记录消费者启动"""
        self.logger.info(f"Kafka消费者启动: topic={topic}, group_id={group_id}")
        self.struct_logger.info(
            "Kafka consumer started",
            topic=topic,
            group_id=group_id
        )
    
    def log_message_received(self, topic: str, partition: int, offset: int, 
                           message_size: int = None) -> None:
        """记录消息接收"""
        extra = {
            'topic': topic,
            'partition': partition,
            'kafka_offset': offset
        }
        if message_size is not None:
            extra['message_size'] = message_size
        
        self.logger.debug(
            f"收到Kafka消息: {topic}[{partition}]@{offset}",
            extra=extra
        )
    
    def log_consumer_error(self, error: str, topic: str = None) -> None:
        """记录消费者错误"""
        extra = {}
        if topic:
            extra['topic'] = topic
        
        self.logger.error(f"Kafka消费者错误: {error}", extra=extra)
        self.struct_logger.error(
            "Kafka consumer error",
            error=error,
            topic=topic
        )
    
    def log_dlq_message(self, original_topic: str, error: str, 
                       dlq_topic: str) -> None:
        """记录DLQ消息"""
        self.logger.warning(
            f"消息发送到DLQ: {original_topic} -> {dlq_topic}, 错误: {error}"
        )
        self.struct_logger.warning(
            "Message sent to DLQ",
            original_topic=original_topic,
            dlq_topic=dlq_topic,
            error=error
        )


# 预定义的日志记录器实例
alert_logger = AlertLogger()
kafka_logger = KafkaLogger()