"""
""""""
MSS智能安全运营Agent - 主应用入口
FastAPI应用程序，提供Web API和启动Kafka消费者
"""

import asyncio
import logging
from contextlib import asynccontextmanager
from typing import Dict, Any

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
import uvicorn

from app.core.config import settings
from app.core.logger import setup_logging, get_logger
from app.core.kafka_client import kafka_manager, create_alert_consumer
from app.services.alert_processor import process_alert_async, get_processing_statistics


# 设置日志
setup_logging(
    log_level=settings.app.log_level,
    log_file=settings.app.log_file,
    enable_json=not settings.app.debug
)

logger = get_logger(__name__)

# Kafka消费者任务
kafka_consumer_task = None


async def kafka_consumer_loop():
    """Kafka消费者主循环"""
    logger.info("启动Kafka消费者循环")
    
    try:
        # 创建消费者
        consumer = await create_alert_consumer()
        consumer.start()
        
        while consumer.running:
            try:
                # 轮询消息
                message = consumer.poll_message(timeout=1.0)
                
                if message is None:
                    continue
                
                alert_data = message['data']
                metadata = message['metadata']
                
                logger.info(f"收到告警消息: {alert_data.get('alert_id')}")
                
                # 异步处理告警
                asyncio.create_task(process_alert_async(alert_data))
                
                # 提交偏移量
                consumer.commit(metadata)
                
            except Exception as e:
                logger.error(f"处理Kafka消息失败: {e}")
                continue
                
    except Exception as e:
        logger.error(f"Kafka消费者循环失败: {e}")
    finally:
        logger.info("Kafka消费者循环已停止")


@asynccontextmanager
async def lifespan(app: FastAPI):
    """应用生命周期管理"""
    global kafka_consumer_task
    
    # 启动时
    logger.info("启动MSS安全Agent应用")
    
    # 启动Kafka消费者
    kafka_consumer_task = asyncio.create_task(kafka_consumer_loop())
    
    yield
    
    # 关闭时
    logger.info("关闭MSS安全Agent应用")
    
    # 停止Kafka消费者
    if kafka_consumer_task:
        kafka_consumer_task.cancel()
        try:
            await kafka_consumer_task
        except asyncio.CancelledError:
            pass
    
    # 停止Kafka客户端
    kafka_manager.stop_all()


# 创建FastAPI应用
app = FastAPI(
    title=settings.app.app_name,
    version=settings.app.version,
    description="MSS智能安全运营Agent - 基于LangChain和DeepSeek的自动化安全告警处置系统",
    lifespan=lifespan
)

# 添加CORS中间件
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/")
async def root():
    """根路径"""
    return {
        "name": settings.app.app_name,
        "version": settings.app.version,
        "status": "running",
        "description": "MSS智能安全运营Agent"
    }


@app.get("/health")
async def health_check():
    """健康检查"""
    return {
        "status": "healthy",
        "timestamp": "2025-04-05T10:00:00Z",
        "version": settings.app.version
    }


@app.get("/statistics")
async def get_statistics():
    """获取处理统计信息"""
    try:
        stats = get_processing_statistics()
        return {
            "status": "success",
            "statistics": stats,
            "timestamp": "2025-04-05T10:00:00Z"
        }
    except Exception as e:
        logger.error(f"获取统计信息失败: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/process-alert")
async def process_alert_manual(alert_data: Dict[str, Any]):
    """手动处理告警（用于测试）"""
    try:
        logger.info(f"手动处理告警: {alert_data.get('alert_id')}")
        
        report = await process_alert_async(alert_data)
        
        if report:
            return {
                "status": "success",
                "report_id": report.report_id,
                "decision": report.decision.value,
                "confidence": report.confidence_score
            }
        else:
            return {
                "status": "failed",
                "message": "告警处理失败"
            }
            
    except Exception as e:
        logger.error(f"手动处理告警失败: {e}")
        raise HTTPException(status_code=500, detail=str(e))


if __name__ == "__main__":
    uvicorn.run(
        "app.main:app",
        host=settings.app.host,
        port=settings.app.port,
        reload=settings.app.debug,
        log_level=settings.app.log_level.lower()
    )