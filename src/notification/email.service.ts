import { Injectable, OnModuleInit } from '@nestjs/common';
import * as nodemailer from 'nodemailer';
import * as hbs from 'handlebars';
import * as fs from 'fs';
import * as path from 'path';

@Injectable()
export class EmailService implements OnModuleInit {
    private transporter: nodemailer.Transporter | null = null;

    async onModuleInit() {
        await this.initTransporter();
    }

    private async initTransporter() {
        const isProduction = process.env.NODE_ENV === 'production';

        if (isProduction) {
            this.transporter = await nodemailer.createTransport({
                service: 'gmail',
                auth: {
                    user: process.env.MAIL_SENDER,
                    pass: process.env.MAIL_PASSWORD, // App password
                },
            });

        } else {
            const testAccount = await nodemailer.createTestAccount();

            this.transporter = nodemailer.createTransport({
                host: 'smtp.ethereal.email',
                port: 587,
                secure: false,
                auth: {
                    user: testAccount.user,
                    pass: testAccount.pass,
                },
                // connectionTimeout: 10000,
                // greetingTimeout: 10000,
                // socketTimeout: 10000,
                logger: false,   // log SMTP conversation
                debug: false,
                tls: { rejectUnauthorized: false },
            });

        }
    }

    private getTemplatePath(templateName: string): string {
        const distPath = path.join(__dirname, 'templates', `${templateName}.hbs`);
        if (fs.existsSync(distPath)) return distPath;

        const devPath = path.join(
            process.cwd(),
            'src',
            'notification',
            'templates',
            `${templateName}.hbs`,
        );
        if (fs.existsSync(devPath)) return devPath;

        throw new Error(`Email template not found: ${templateName}.hbs`);
    }

    private compileTemplate(
        templateName: string,
        context: Record<string, any>,
    ): string {
        const filePath = this.getTemplatePath(templateName);
        const source = fs.readFileSync(filePath, 'utf8');
        const compiled = hbs.compile(source);
        return compiled(context);
    }

    async sendEmail({
        from,
        to,
        subject,
        template,
        context,
    }: {
        from?: string;
        to: string;
        subject: string;
        template: string;
        context: Record<string, any>;
    }) {
        if (!this.transporter) {
            throw new Error('Email transporter not initialized yet');
        }

        const html = this.compileTemplate(template, context);

        try {
            const info = await this.transporter.sendMail({
                from:
                    from ||
                    process.env.MAIL_SENDER ||
                    '"Threat Tracker" <no-reply@example.com>',
                to,
                subject,
                html,
            });

            console.log('📧 Email sent to:', to);

            if (process.env.NODE_ENV !== 'production') {
                const previewUrl = nodemailer.getTestMessageUrl(info);

                if (previewUrl) {
                    console.log(`🔍 Preview URL for ${to}: ${previewUrl}`)
                };
            }
        } catch (error) {
            console.error('❌ Email error:', error);
            throw new Error(`Failed to send email: ${error.message}`);

        }
    }
}

