import { Module } from '@nestjs/common';
import { EmailService } from './email.service';
import { PushNotificationService } from './push-notification.service';
import { NotificationController } from './notification.controller';

@Module({
  providers: [EmailService, PushNotificationService],
  exports: [EmailService, PushNotificationService],
  controllers: [NotificationController]
})
export class NotificationModule { }
