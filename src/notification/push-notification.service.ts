import admin from '../utils/firebase-admin';
import { Injectable } from '@nestjs/common';

@Injectable()
export class PushNotificationService {
    async sendToDevice(
        deviceToken: string,
        title: string,
        body: string,
        data?: Record<string, string>
    ) {
        const message = {
            token: deviceToken,
            notification: { title, body },
            data,
        };

        try {
            const response = await admin.messaging().send(message);
            console.log(' Push sent:', response);
        } catch (error) {
            console.error(' Push error:', error);
        }
    }
}
