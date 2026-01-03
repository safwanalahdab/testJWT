from django.contrib.auth import authenticate , get_user_model 
from django.db.models import Q 
from rest_framework import serializers 

User = get_user_model()

class LoginSerizlizer( serializers.Serializer ) :
    identifier = serializers.CharField() 
    password = serializers.CharField( write_only = True ) 

    def validate( self , attrs ) :
         identifier = ( attrs.get("identifier") or "" ).strip()
         password = attrs.get("password") or "" 

         if not identifier or not password : 
              raise serializers.ValidationError({"Error" : "الرجاء ادخال كلمة المرور او اسم المستخدم"})
         
         user = User.objects.filter(
              Q( username__iexact = identifier ) | Q( email__iexact = identifier )
         ).first()

         if not user : 
              raise serializers.ValidationError({"error":"اسم المستخدم او الايميل غير موجود"})
         
         auth_user = authenticate( username = user.username , password = password ) 
         if not auth_user : 
              raise serializers.ValidationError({"error" : "اسم المستخدم او كلمة المرور غير صحيحة"})
         
         attrs["user"] = auth_user 
         return attrs 