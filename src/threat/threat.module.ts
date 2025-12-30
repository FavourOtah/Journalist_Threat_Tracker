import { Module } from '@nestjs/common';
import { ThreatController } from './threat.controller';
import { ThreatService } from './threat.service';
import { ThreatDetectionService } from './threat-detection.service';
import { NotificationModule } from 'src/notification/notification.module';

@Module({
  imports: [NotificationModule],
  controllers: [ThreatController],
  providers: [ThreatService, ThreatDetectionService],
  exports: [ThreatDetectionService, ThreatService],
})
export class ThreatModule { }
