from django.shortcuts import render
from django.contrib.auth import get_user_model
from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework import status, permissions
from rest_framework_simplejwt.tokens import RefreshToken
from rest_framework_simplejwt.exceptions import TokenError

from .serializers import LoginSerizlizer 


User = get_user_model() 
REFRESH_COOKIE_NAME = "refresh_token" 

def set_refresh_cookie( response , refresh_token : str ) :
    response.set_cookie(
        key = REFRESH_COOKIE_NAME ,
        value = refresh_token , 
        httponly = True , 
        secure = False , 
        samesite = "Lax" , 
        path = "/api/auth/" ,
        max_age = 14 * 24 * 60 * 60 ,
    )

def clear_refresh_cookie ( response ) :
    response.delete_cookie(
        key = REFRESH_COOKIE_NAME , 
        path = "/api/auth/" ,
    )


class LoginView ( APIView ) : 
    permission_classes = [ permissions.AllowAny ] 

    def post( self , request ) :
        serializer = LoginSerizlizer( data = request.data ) 
        serializer.is_valid( raise_exception = True ) 
        user = serializer.validated_data['user']  

        refresh = RefreshToken.for_user(user) 
        access = str(refresh.access_token)

        response = Response(
            {
                "Message" : "تم تسجيل الدخول بنجاح" ,
                "access" : access , 
                "user" : {
                    "id" : user.id , 
                    "username" : user.username , 
                    "email" : user.email ,
                }
            } , 
            status = status.HTTP_200_OK 
        )
        set_refresh_cookie( response , str(refresh) ) 
        return response 

class RefreshView( APIView ) : 
    permission_classes = [ permissions.AllowAny ] 

    def post( self , request ) :
        refresh_token  = request.COOKIES.get(REFRESH_COOKIE_NAME)
        if not refresh_token : 
            return Response({"Eror" : "No refresh token"} , status = status.HTTP_401_UNAUTHORIZED )
        try : 
           old_refresh = RefreshToken(refresh_token)
           user_id = old_refresh.get("user_id")

        except : 
            return Response({"Invalid refresh token" : "Invalid refresh token" } , status = status.HTTP_401_UNAUTHORIZED )
        
        user = User.objects.filter( id = user_id ).first() 
        if not user : 
            return Response({ "Error" : "user not found"} , status = status.HTTP_401_UNAUTHORIZED )
        
        old_refresh.blacklist()

        new_refresh = RefreshToken.for_user(user) 
        new_access = str(new_refresh.access_token)

        response = Response(
            {
                "access" : new_access ,
            }
            ,
            status = status.HTTP_200_OK
        )

        set_refresh_cookie( response , str(new_refresh) ) 
        return response 
 
class LogoutView( APIView ) : 
   permission_classes = [ permissions.IsAuthenticated ]

   def post( self , request ) : 
       refresh_token =  request.COOKIES.get(REFRESH_COOKIE_NAME)
       RefreshToken(refresh_token).blacklist() 

       response = Response({"Message" : "تم تسجيل الخروج بنجاح"} , status = status.HTTP_200_OK )
       clear_refresh_cookie(response)

       return response
   
class MeView( APIView ) :
    permission_classes = [ permissions.IsAuthenticated ] 

    def get( self , request ) : 
        user = request.user 

        response = Response(
            {
                "id" : user.id , 
                "username" : user.username ,
                 "email" : user.email ,
            }
        )
        return response 