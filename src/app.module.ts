import { Module } from '@nestjs/common';
import { AppController } from './app.controller';
import { AppService } from './app.service';
import { UserModule } from './user/user.module';
import { AuthModule } from './auth/auth.module';
import { PrismaModule } from './prisma/prisma.module';
import { ConfigModule } from '@nestjs/config';
import { ThreatModule } from './threat/threat.module';
import { NotificationModule } from './notification/notification.module';
import { TokenModule } from './token/token.module';

@Module({
  imports: [
    ConfigModule.forRoot({
      isGlobal: true,
      envFilePath: '.env',
    }),
    UserModule,
    AuthModule,
    PrismaModule,
    ThreatModule,
    NotificationModule,
    TokenModule],
  controllers: [AppController],
  providers: [AppService],
})
export class AppModule { }
