import { Body, Controller, Delete, Get, Param, Patch, Req, UseGuards, ValidationPipe } from '@nestjs/common';
import { AuthGuard } from '@nestjs/passport';
import { Request } from 'express';
import { JwtGuard } from 'src/auth/guard';
import { GetUser, RoleDecorator } from 'src/auth/decorator';
import { RolesGuard } from 'src/auth/guard';
import { Role, User } from 'generated/prisma';
import { UserService } from './user.service';
import { UpdateUserDto } from './dto';



@UseGuards(JwtGuard)
@Controller('users')
export class UserController {
    constructor(private readonly userService: UserService) { }


    //Admin-only: get all users
    @UseGuards(RolesGuard)
    @RoleDecorator(Role.ADMIN)
    @Get()
    getAllUsers(@Req() req: Request) {

        return this.userService.getAllUsers();
    }



    //User getting own data
    @UseGuards(JwtGuard)
    @Get('me')
    getMyProfile(@GetUser('sub') userId: string) {
        //console.log('User ID from JWT :', userId)

        return this.userService.getUserById(userId)
    }



    //Admin getting user by id
    @UseGuards(RolesGuard)
    @RoleDecorator(Role.ADMIN)
    @Get(':id')
    getUserById(@Param('id') id: string) {

        return this.userService.getUserById(id)
    }



    //updating a user. Only the owner of the account or an admin is able to make update
    @Patch(':id')
    updateUser(
        @Param('id') targetUserId: string,
        @GetUser('sub') requesterId: string,
        @GetUser('role') requesterRole: Role,
        @Body(ValidationPipe) dto: UpdateUserDto
    ) {

        return this.userService.updateUser(requesterId, targetUserId, dto, requesterRole)
    };


    //delete a user
    @Delete(':id')
    deleteUser(@Param('id') targetUserId: string,
        @GetUser('sub') requesterId: string,
        @GetUser('role') requesterRole: Role) {
        return this.userService.deleteUser(targetUserId, requesterId, requesterRole)
    }

}
