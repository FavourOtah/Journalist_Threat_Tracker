import { ForbiddenException, Injectable, NotFoundException } from '@nestjs/common';
import { PrismaService } from 'src/prisma/prisma.service';
import { UpdateUserDto } from './dto';
import * as argon from 'argon2'
import { Role } from 'generated/prisma';

@Injectable()
export class UserService {
    constructor(private prisma: PrismaService) { }

    //getting all users
    async getAllUsers() {
        return this.prisma.user.findMany({
            select: {
                id: true,
                email: true,
                role: true,
                firstName: true,
                lastName: true,
                createdAt: true,
            },
        });
    }

    //geeting single user by id
    async getUserById(userId: string) {
        const user = await this.prisma.user.findUnique({
            where: { id: userId },
            select: {
                id: true,
                email: true,
                firstName: true,
                lastName: true,
                role: true,
                createdAt: true,
                threats: {
                    select: {
                        id: true,
                        type: true,
                        severity: true,
                        ipAddress: true,
                        detectedAt: true,
                    },
                },
            },
        });

        if (!user) throw new NotFoundException('User not found');
        return user;
    }



    //updating user
    async updateUser(requesterId: string, targetUserId: string, dto: UpdateUserDto, requesterRole: Role) {

        //preventing regular users from updating other users
        const isSelf = requesterId === targetUserId;

        if (!isSelf && requesterRole !== Role.ADMIN) {
            throw new ForbiddenException('You are not authorised to update this user')
        }

        //preventing regular users from updating their role
        if (requesterRole !== Role.ADMIN) {
            delete dto.role
        }

        //preventing admins from updating users password
        if (dto.password && !isSelf && requesterRole === Role.ADMIN) {
            throw new ForbiddenException("Admins cannot update user passwords directly")
        }

        //hash password if updated 
        if (dto.password) {
            dto.password = await argon.hash(dto.password)
        }

        console.log({ dto })

        //updating the user 
        return this.prisma.user.update({
            where: { id: targetUserId },
            data: dto,
            select: {
                id: true,
                email: true,
                firstName: true,
                lastName: true,
                role: true,
                createdAt: true
            }
        })
    };

    async deleteUser(targetUserId: string, requesterId: string, requesterRole: Role) {
        //ensuring that only the owners of an account and the admins can delete the account
        const isSelf = requesterId === targetUserId

        if (!isSelf && requesterRole !== Role.ADMIN) {
            throw new ForbiddenException('You are not authorissed to perform this action')
        }


        const user = await this.prisma.user.findUnique({ where: { id: targetUserId } })
        if (!user) throw new NotFoundException('User not found')

        return this.prisma.user.delete({
            where: { id: targetUserId },
            select: {
                id: true,
                email: true,
                firstName: true,
                lastName: true,
                role: true
            }
        })
    }


}
