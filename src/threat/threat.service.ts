import { Injectable, NotFoundException } from '@nestjs/common';
import { PrismaService } from 'src/prisma/prisma.service';
import { CreateThreatDto } from './dto';
import { PushNotificationService } from 'src/notification/push-notification.service';
import { EmailService } from 'src/notification/email.service';
import { getFullName } from 'src/utils/helpers';
import { updateThreatStatusDto } from './dto/update';

@Injectable()
export class ThreatService {
    constructor(private prisma: PrismaService,
        private emailService: EmailService,
        private pushNotification: PushNotificationService
    ) { }



    //creating threats SYSTEM?USER
    async createThreat(dto: CreateThreatDto, userId?: string, detectedBy?: 'SYSTEM' | 'USER') {
        detectedBy = detectedBy ?? (userId ? 'USER' : 'SYSTEM')
        // Save the threat to DB
        const threat = await this.prisma.threat.create({
            data: {
                ...dto,
                reporterId: userId ?? null,
                detectedBy
            },
        });

        let reporter: string = 'System';

        if (detectedBy === 'USER' && userId) {
            // Find and notify the user (reporter)
            const user = await this.prisma.user.findUnique({
                where: { id: userId },
            });

            if (user) {
                reporter = getFullName(user);

                // Logging to console
                console.log(`Reporter is: ${user.email}`);


                //notifying the user
                await this.emailService.sendEmail({
                    to: user.email,
                    subject: 'Your Threat Report Has Been Received',
                    template: 'user-threat-confirmation',
                    context: {
                        name: getFullName(user),
                        type: dto.type,
                        description: dto.description,
                    },
                });



                // Notify user via push
                if (user.deviceToken) {
                    await this.pushNotification.sendToDevice(
                        user.deviceToken,
                        'Threat Reported',
                        `You reported a ${dto.type} threat.`
                    );
                }
            }
        }


        // Notify admins (whether user-reported or system-detected)
        const admins = await this.prisma.user.findMany({
            where: { role: 'ADMIN' },
        });

        //consoling the admins receiving the notification
        for (const admin of admins) {
            console.log(`Sending to admin: ${admin.email}`);


            //sending mails to admins
            await this.emailService.sendEmail({
                to: admin.email,
                subject: detectedBy === 'USER' ? 'User-submitted Threat' : 'System-detected Threat',
                template: detectedBy === 'USER' ? 'admin-user-report' : 'admin-system-alert',
                context: {
                    type: dto.type,
                    description: dto.description,
                    reporter: reporter,
                },
            });

            // // Notify admins via push
            if (admin.deviceToken) {
                await this.pushNotification.sendToDevice(
                    admin.deviceToken,
                    userId ? 'User-submitted Threat' : 'System Alert',
                    userId
                        ? `A user just reported a ${dto.type} threat.`
                        : `A system-detected ${dto.type} threat was logged.`
                );
            }
        }

        return threat;
    }


    //USER
    //getting all threats for a user
    async getUserThreats(userId: string) {
        return this.prisma.threat.findMany({
            where: { reporterId: userId },
            orderBy: { detectedAt: 'desc' }
        })
    }


    //Get user scan history
    async getUserScanHistory(userId: string) {
        return this.prisma.urlScanHistory.findMany({
            where: { userId },
            orderBy: { createdAt: 'desc' },
        });
    }


    //Logging a Url Scan
    async logUrlScan(userId: string, url: string, flagged: boolean, reason?: string) {
        return this.prisma.urlScanHistory.create({
            data: {
                userId,
                url,
                flagged,
                reason,
            }
        })
    }




    //ADMIN SERVICES

    //getting all threats(admin)
    async getAllThreats() {
        return this.prisma.threat.findMany({
            orderBy: { detectedAt: 'desc' },
        });
    }

    //getting single threat by id(admin)
    async getThreatById(id: string) {
        const threat = await this.prisma.threat.findUnique({
            where: { id }
        });
        if (!threat) throw new NotFoundException('Threat not found');
        return threat;
    }


    //update threat status(admin)
    async updateThreatStatus(id: string, dto: updateThreatStatusDto) {
        await this.getThreatById(id);

        return this.prisma.threat.update({
            where: { id },
            data: {
                status: dto.status,
                updatedAt: new Date(),
                notes: dto.notes
            }
        })
    };



    //Delete threat (admin)
    async deleteThreat(id: string) {
        await this.getThreatById(id);
        return this.prisma.threat.delete({
            where: { id }
        })
    }


    //getting threat statistics
    async getThreatStatistics() {
        const [totalThreats, userReports, systemDetections, phishingScans, threatByType, recentThreats] = await Promise.all([

            this.prisma.threat.count(),

            this.prisma.threat.count({
                where: { detectedBy: 'USER' }
            }),

            this.prisma.threat.count({
                where: { detectedBy: 'SYSTEM' },
            }),

            this.prisma.urlScanHistory.count(),


            this.prisma.threat.groupBy({
                by: ['type'],
                _count: true,
            }),

            this.prisma.threat.findMany({
                orderBy: { detectedAt: 'desc' },
                take: 5
            })

        ])

        return {
            totalThreats,
            totalPhishingScans: phishingScans,
            threatsReportedBYuser: userReports,
            threatsDetectedBySystem: systemDetections,
            threatsByType: threatByType.reduce((acc, item) => {
                acc[item.type] = item._count;
                return acc;
            }, {} as Record<string, number>),

        }
    }


}
