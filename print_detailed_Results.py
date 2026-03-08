import os
import pandas as pd
import json




#SINKS = ['system', '___system', 'bstar_system', 'popen', 'doSystemCmd', 'doShell', 'twsystem', 'CsteSystem', 'cgi_deal_popen', 'ExecShell', 'exec_shell_popen', 'exec_shell_popen_str','wl_exec_cmd','execve', "execl", "_eval", "eval", "sh", "send", "execlp","dosystem"] 
#'strcpy','strcat','sprintf',"strncpy","strncat","sscanf",
SINKS = ['system', '___system', "_system",'bstar_system', 'popen', 'doSystemCmd', 'doShell', 'twsystem', 'CsteSystem', 'cgi_deal_popen', 'ExecShell', 'exec_shell_popen', 'exec_shell_popen_str','wl_exec_cmd','execve', "execl", "_eval", "eval", "sh", "send", "execlp","doSystem"]#"sprintf"] 


#SOURCES = ['acosNvramConfig_read','nvram_get', 'nvram_safe_get', 'nvram_default_get', 'getenv',  'nvram_pf_get', 'acosNvramConfig_get', 'config_get', 'uciGet', 'entry',  'wpa_config_get',  'httpGenListDataGet',  'cJSON_GetArrayItem', 'wpa_config_set', 'vici_find_str', 'DoHardwareComponent',  'device_get_string_value', 'cJSON_Parse', 'uciSet', 'OM_ValGet', 'acosUciConfig_get',  'CAL_abstract_get',  'json_object_object_get', "json_object_object_get_ex", 'json_tokener_parse',  'OM_ValFind', 'get_parameter', 'get_wlan_setting', 'av_dict_get', 'cgi_value',  'stringOut',  'cJSON_GetObjectItem', 'sw_getValueByName', 'querystr', 'find_val', 'log_query',  'value_parser_by_index_D7000', 'getoption', 'WEB_GetVar',  'av_opt_get', 'paramValueFromObjGet',  'help_getObjPtr',  'NCONF_get_string', 'av_metadata_get',  'httpGetEnv',"gets","fgets", "recvfrom", "recvmsg", "recvmsg"]
SOURCES = ["sub_1d170","config_get","NK_query_entry_get","webGetVarString","bcm_nvram_get","GetValue","acosNvramConfig_read","sub_42af24",'sub_42a978','get_cgi',"websGetVar",'nvram_get', 'nvram_safe_get', 'nvram_default_get', 'getenv',  'nvram_pf_get', 'acosNvramConfig_get', 'config_get', 'uciGet', 'entry',  'wpa_config_get',  'httpGenListDataGet',  'cJSON_GetArrayItem', 'wpa_config_set', 'vici_find_str', 'DoHardwareComponent',  'device_get_string_value', 'cJSON_Parse', 'uciSet', 'OM_ValGet', 'acosUciConfig_get',  'CAL_abstract_get',  'json_object_object_get', "json_object_object_get_ex", 'json_tokener_parse',  'OM_ValFind', 'get_parameter', 'get_wlan_setting', 'av_dict_get', 'cgi_value',  'stringOut',  'cJSON_GetObjectItem', 'sw_getValueByName', 'querystr', 'find_val', 'log_query',  'value_parser_by_index_D7000', 'getoption', 'WEB_GetVar',  'av_opt_get', 'paramValueFromObjGet',  'help_getObjPtr',  'NCONF_get_string', 'av_metadata_get',  'httpGetEnv',"gets","fgets", "recvfrom", "recvmsg", "recvmsg"]




remove_functions=["strstr","strcmp","strncmp","strcpy","strncpy","strlcpy","sprintf","snprintf","_eval","SimEngineRDVEX._store_core","strspn","strcspn","sscanf","strchr","strcat",""]




def get_prameters_dictionary(file_name):
    data_dict = {}
    with open(file_name) as file:
        lines = file.readlines()
        i = 0
        while i < len(lines):
            line = lines[i].strip()
            if line.startswith("Prar name : "):
                    key = line.split(": ")[1].strip()
                    i += 2
                    Source_File = {"text_files": [],"bin_files": []}

                    if lines[i].strip().startswith("Text File:"):
                        i+=1
                        while i < len(lines) and not lines[i].strip().startswith("Bin File"):
                            Source_File["text_files"].append(lines[i].strip())
                            i+=1
                    if lines[i].strip().startswith("Bin File"):
                        i+=1
                        while i < len(lines) and not lines[i].strip().startswith("Prar name"):
                            Source_File["bin_files"].append(lines[i].strip())
                            i+=1
                    else:
                        print( lines[i].strip() )
                    data_dict[key] = Source_File
            else:
                i += 1
                
    return data_dict



def list_detected_files(Result_directory):
    #Result_directory= "/home/jovyan/firmware_vr/41_clinic"
    counter=0
    for d in os.listdir(Result_directory):
        for file in os.listdir(Result_directory+"/"+d) :
            if "error" in file  or ".ipynb_checkpoints" in file or "get2set" in file or "visited" in file:
                continue
            filesize=os.path.getsize(Result_directory+"/"+d+"/"+file);
            if filesize >0  :
                print (d ," --> ", file , "   ", filesize)
                counter+=1

    print("counter= ",counter)  
    






def pandas_get_get2set_Dictionary(file,tainted_source_function='',all_paths_file=None):
    myfile=open(file)
    sub_dict_list=[{}]
    '''
    sub_dict_1={}
    sub_dict_2={}
    sub_dict_3={}
    sub_dict_4={}
    sub_dict_5={}
    '''
    #for line in myfile:
    #for line_number,line in enumerate(myfile):
    
    #myfile = pd.read_csv(file, header=None , error_bad_lines=False, warn_bad_lines=False)
    myfile =pd.read_csv(file, header=None , on_bad_lines='skip')
    for line_number,elements in myfile.iterrows():
    
    
        
        checking_time_Falg=False
        Mayb_Sanitized_Flage=False
        sanitization_verified_Flag=False
        sanitization_by_comparison_to_constatnt_Flag=False
        sanitization_by_function_Flag=False
        Not_Sanitized_flag=False # to check
        
        
        
        
        try:
            #%%%% elements=line.split(",")
            if "strlen" in elements.iloc[5].split(":")[1] :
                        continue
            b0=elements.iloc[-1].strip()
            if '#' in b0 :
                b0= set(b0.split('#'))
                if len(b0)==1 :
                    b0=b0.pop()
                else:
                    xx=b0.pop()
                    if '/' in xx :
                        b0=b0.pop()
                    else:
                        b0=xx
            b1=elements.iloc[-2].strip()
            '''
            Sink_name=elements[-3].split(":")[1].strip()
            target_name=elements[1].split(":")[1].strip()
            source_name= elements[2].split(":")[1].strip()
            taint_source=elements[5].split(":")[1].strip()
            source_insr_addr= elements[3].split(":")[1].strip()
            sink_insr_add  = elements[6].split(":")[1].strip()
            '''
            
            source_name= elements.iloc[2].split(":")[1].strip()
            taint_source=elements.iloc[5].split(":")[1].strip()
            Sink_name=elements.iloc[8].split(":")[1].strip()
            checking_time= int(elements.iloc[9].split(":")[1].strip())
            source_insr_addr= elements.iloc[3].split(":")[1].strip()
            sink_insr_add  = elements.iloc[6].split(":")[1].strip()
            
            conditions_str= elements.iloc[10].split(":")[1].strip()
            #if ',' in conditions_str:
            visited_fnctions=elements.iloc[-4].split(":")[1].strip().split("#")
            #else:
            #    visited_fnctions=elements[11].split(":")[1].strip().split("#")
            
            if taint_source in ["strtok","strchr","atoi","atof","strspn","strtol","fork","rand","malloc"]:#"getenv",
                #print(file, " ", line)
                continue
            #else:
            #    continue
            path_type=1
            if checking_time!=0:
                checking_time_Falg=True
                visited_fnctions = [x for x in visited_fnctions if x not in remove_functions and x!=taint_source]
                for index,fn in enumerate(visited_fnctions):
                    checking_time_Falg=False
                    all_paths_file.write(f'{fn},{index},{line_number},{checking_time},{taint_source},{Sink_name},{path_type},{b0},{b1},{file},{target_name},{source_insr_addr},{sink_insr_add}\n')
                        
                '''
                if checking_time_Falg:
                    fn="no_Fun"
                    index=-1
                    all_paths_file.write(f'{fn},{index},{line_number},{checking_time},{taint_source},{Sink_name},{path_type},{b0},{b1},{file},{target_name},{source_insr_addr},{sink_insr_add}\n')
                '''
                # very important for sanitization removal
                continue
            
            
            

            # conditions_str:r0@(r0<4> != 0x1<32>)#r0@(r0<4> != 0x1<32>)#r0@(r0<4> <= 0x2<32>) 
            conditions_str = elements.iloc[10].split(":")[1].strip()

            # visited_fnctions= elements.iloc[11].split(":")[1].strip()
            visited_fnctions = elements.iloc[11].split(":")[1].strip().split("#")
            # fail2captureConditionsTime= elements[12].split(":")[1].strip()
            error_messges_str = elements.iloc[13].split(":")[1].strip() if len(elements.iloc[13].strip()) > 0 else ""
            # str_length_visited_function 
            str_length_visited_function = elements.iloc[14].split(":")[1].strip()
            # path= : 0x17380#0x17380#0x1719c#0x17178 , keyword: SERVER_ID  

            if keyword == "empty_function_parameter" or keyword == "empty_global" or keyword == "not_static_string":
                continue

            # ontinue
            if len(error_messges_str) > 0:
                error_messges = error_messges_str.split("#")
            else:
                error_messges = ""
            if len(conditions_str) > 0:
                conditions = conditions_str.split("#")
                operands = []
                integers_list = []
                for con in conditions:
                    math = ""
                    if "!=" in con:
                        math = "!="
                    elif "==" in con:
                        math = "=="
                    elif "<=" in con:
                        math = "<="
                    elif "!=" in con:
                        math = "!4"
                    elif ">=" in con:
                        math = ">="
                    elif " <" in con:
                        math = " <"
                    elif " >" in con:
                        math = " >"
                    if "<s" in con:
                        math = "<s"
                    if "<=s" in con:
                        math = "<=s"
                    parts = con.split(math)
                    # print(math,parts,parts[1][:-5] if '<32>' in parts[1] or '<63>' in parts[1] else parts[1][:-4])
                    if '<32>' in parts[1] or '<63>' in parts[1]:
                        int_value = parts[1][:-5]
                        try:
                            integers_list.append(int(int_value, 16))
                        except Exception as e:
                            # 'r3@(r3<4> != ((t46) ? (0x2a<32>)'
                            if "?" in int_value:
                                parts = int_value.split("?")
                                if '<32>' in parts[1] or '<63>' in parts[1]:
                                    int_value = parts[1][:-5]
                                    integers_list.append(int(int_value, 16))
                        # print(math,parts, int(int_value,16))
                    else:
                        operand = parts[1][:-4]
                        operands.append(operand)
                        # print(math,parts, operand )        

                sum_integers = sum(integers_list)
                if (len(integers_list) > 0 and sum_integers > 0) or len(operands) > 0:
                    # it is a sanitization
                    # sanitization_verified_counter+=1
                    sanitization_verified_Flag = True
                    sanitization_by_comparison_to_constatnt_Flag = True
                elif sum_integers == 0:
                    # we need to anlayis the error meddeges
                    if len(error_messges) > 0:
                        # sanitization_verified_counter+=1
                        sanitization_verified_Flag = True
                        sanitization_by_function_Flag = True

            # print("--------------------------")
            # continue

            for sani_fun in ["atoi","atof", "strcmp", "strncmp", "acosNvramConfig_match"]:
                if sani_fun in visited_fnctions:
                    sanitization_by_function_Flag = True
                    break

            if len(error_messges) > 0:
                sanitization_verified_Flag = True

            if checking_time > 0:
                checking_time_Falg = True

            if checking_time == -1 or fail2captureConditionsTime > 0:
                Mayb_Sanitized_Flage = True

            if function_contianing_Sink not in Finding_dict:
                Finding_dict[function_contianing_Sink] = [Sink_name]
            else:
                Finding_dict[function_contianing_Sink].append(Sink_name)

            
            if sanitization_by_function_Flag or sanitization_verified_Flag or checking_time_Falg or Mayb_Sanitized_Flage:
                continue
            
            
            
            
            
            
            
            
            
            #if taint_source!=tainted_source_function:#"get_cgi" :
            #    continue

            b0=b0.strip()
            if b0== "not_static_string" or  b1== "not_static_string":
                continue
            index=0
            while b0 in sub_dict_list[index] :
                #sub_dict_list.append({})
                index+=1
                if len(sub_dict_list)<= index :
                    sub_dict_list.append({})
                #index+=1
                #break
            sub_dict_list[index][b0]=(b1,source_name,target_name,taint_source,Sink_name,source_insr_addr,sink_insr_add,os.path.basename(file))
            '''
            if  b0 not in sub_dict:
                #sub_dict[b0]=(b1,target_name,taint_source,Sink_name)
                sub_dict[b0]=(b1,source_name,target_name,taint_source,Sink_name,source_insr_addr,sink_insr_add,os.path.basename(file))
                #sub_dict[b0]=[(b1,source_name,target_name,taint_source,Sink_name,source_insr_addr,sink_insr_add,os.path.basename(file))]
            
            elif  b0 not in sub_dict_1:
                sub_dict_1[b0]=(b1,source_name,target_name,taint_source,Sink_name,source_insr_addr,sink_insr_add,os.path.basename(file))
                
            elif  b0 not in sub_dict_2:
                sub_dict_2[b0]=(b1,source_name,target_name,taint_source,Sink_name,source_insr_addr,sink_insr_add,os.path.basename(file))
            elif  b0 not in sub_dict_3:
                sub_dict_3[b0]=(b1,source_name,target_name,taint_source,Sink_name,source_insr_addr,sink_insr_add,os.path.basename(file))
                
            elif  b0 not in sub_dict_4:
                sub_dict_4[b0]=(b1,source_name,target_name,taint_source,Sink_name,source_insr_addr,sink_insr_add,os.path.basename(file))
            elif  b0 not in sub_dict_5:
                sub_dict_5[b0]=(b1,source_name,target_name,taint_source,Sink_name,source_insr_addr,sink_insr_add,os.path.basename(file))
            
            #else:
            #    sub_dict[b0].append((b1,source_name,target_name,taint_source,Sink_name,source_insr_addr,sink_insr_add,os.path.basename(file)))
            '''
        except Exception as e:
            continue
            print(e)
            print(line)
            raise e
            #print(elements[-4])
            #raise e
            continue
            
            print(e)
            print(file)
            raise e
    #print(sub_dict)
    return sub_dict_list
    #return [sub_dict,sub_dict_1,sub_dict_2,sub_dict_3,sub_dict_4]
         




def get_get2set_Dictionary(file,tainted_source_function='',all_paths_file=None):
    myfile=open(file)
    sub_dict_list=[{}]
    '''
    sub_dict_1={}
    sub_dict_2={}
    sub_dict_3={}
    sub_dict_4={}
    sub_dict_5={}
    '''
    #for line in myfile:
    for line_number,line in enumerate(myfile):
        
        checking_time_Falg=False
        Mayb_Sanitized_Flage=False
        sanitization_verified_Flag=False
        sanitization_by_comparison_to_constatnt_Flag=False
        sanitization_by_function_Flag=False
        Not_Sanitized_flag=False # to check
        
        
        
        
        try:
            elements=line.split(",")
            if "strlen" in elements[5].split(":")[1] :
                        continue
            b0=elements[-1].strip()
            if '#' in b0 :
                b0= set(b0.split('#'))
                if len(b0)==1 :
                    b0=b0.pop()
                else:
                    xx=b0.pop()
                    if '/' in xx :
                        b0=b0.pop()
                    else:
                        b0=xx
            b1=elements[-2].strip()
            '''
            Sink_name=elements[-3].split(":")[1].strip()
            target_name=elements[1].split(":")[1].strip()
            source_name= elements[2].split(":")[1].strip()
            taint_source=elements[5].split(":")[1].strip()
            source_insr_addr= elements[3].split(":")[1].strip()
            sink_insr_add  = elements[6].split(":")[1].strip()
            '''
            
            target_name=elements[1].split(":")[1].strip()
            source_name= elements[2].split(":")[1].strip()
            taint_source=elements[5].split(":")[1].strip()
            Sink_name=elements[8].split(":")[1].strip()
            checking_time= int(elements[9].split(":")[1].strip())
            source_insr_addr= elements[3].split(":")[1].strip()
            sink_insr_add  = elements[6].split(":")[1].strip()
            
            conditions_str= elements[10].split(":")[1].strip()
            #if ',' in conditions_str:
            visited_fnctions=elements[-4].split(":")[1].strip().split("#")
            #else:
            #    visited_fnctions=elements[11].split(":")[1].strip().split("#")
            
            if taint_source in ["strtok","strchr","atoi","strspn","strtol","fork","rand","malloc"]:#"getenv",
                #print(file, " ", line)
                continue
            #else:
            #    continue
            path_type=1
            if checking_time!=0:
                checking_time_Falg=True
                visited_fnctions = [x for x in visited_fnctions if x not in remove_functions and x!=taint_source]
                for index,fn in enumerate(visited_fnctions):
                    checking_time_Falg=False
                    all_paths_file.write(f'{fn},{index},{line_number},{checking_time},{taint_source},{Sink_name},{path_type},{b0},{b1},{file},{target_name},{source_insr_addr},{sink_insr_add}\n')
                        
                '''
                if checking_time_Falg:
                    fn="no_Fun"
                    index=-1
                    all_paths_file.write(f'{fn},{index},{line_number},{checking_time},{taint_source},{Sink_name},{path_type},{b0},{b1},{file},{target_name},{source_insr_addr},{sink_insr_add}\n')
                '''
                # very important for sanitization removal
                continue
            
            
            

            # conditions_str:r0@(r0<4> != 0x1<32>)#r0@(r0<4> != 0x1<32>)#r0@(r0<4> <= 0x2<32>) 
            conditions_str = elements[10].split(":")[1].strip()

            # visited_fnctions= elements.iloc[11].split(":")[1].strip()
            visited_fnctions = elements[11].split(":")[1].strip().split("#")
            # fail2captureConditionsTime= elements[12].split(":")[1].strip()
            error_messges_str = elements[13].split(":")[1].strip() if len(elements[13].strip()) > 0 else ""
            # str_length_visited_function 
            str_length_visited_function = elements[14].split(":")[1].strip()
            # path= : 0x17380#0x17380#0x1719c#0x17178 , keyword: SERVER_ID  
            path= elements[15].split(':')[1]

            if keyword == "empty_function_parameter" or keyword == "empty_global" or keyword == "not_static_string":
                continue

            # ontinue
            if len(error_messges_str) > 0:
                error_messges = error_messges_str.split("#")
            else:
                error_messges = ""
            if len(conditions_str) > 0:
                conditions = conditions_str.split("#")
                operands = []
                integers_list = []
                for con in conditions:
                    math = ""
                    if "!=" in con:
                        math = "!="
                    elif "==" in con:
                        math = "=="
                    elif "<=" in con:
                        math = "<="
                    elif "!=" in con:
                        math = "!4"
                    elif ">=" in con:
                        math = ">="
                    elif " <" in con:
                        math = " <"
                    elif " >" in con:
                        math = " >"
                    if "<s" in con:
                        math = "<s"
                    if "<=s" in con:
                        math = "<=s"
                    parts = con.split(math)
                    # print(math,parts,parts[1][:-5] if '<32>' in parts[1] or '<63>' in parts[1] else parts[1][:-4])
                    if '<32>' in parts[1] or '<63>' in parts[1]:
                        int_value = parts[1][:-5]
                        try:
                            integers_list.append(int(int_value, 16))
                        except Exception as e:
                            # 'r3@(r3<4> != ((t46) ? (0x2a<32>)'
                            if "?" in int_value:
                                parts = int_value.split("?")
                                if '<32>' in parts[1] or '<63>' in parts[1]:
                                    int_value = parts[1][:-5]
                                    integers_list.append(int(int_value, 16))
                        # print(math,parts, int(int_value,16))
                    else:
                        operand = parts[1][:-4]
                        operands.append(operand)
                        # print(math,parts, operand )        

                sum_integers = sum(integers_list)
                if (len(integers_list) > 0 and sum_integers > 0) or len(operands) > 0:
                    # it is a sanitization
                    # sanitization_verified_counter+=1
                    sanitization_verified_Flag = True
                    sanitization_by_comparison_to_constatnt_Flag = True
                elif sum_integers == 0:
                    # we need to anlayis the error meddeges
                    if len(error_messges) > 0:
                        # sanitization_verified_counter+=1
                        sanitization_verified_Flag = True
                        sanitization_by_function_Flag = True

            # print("--------------------------")
            # continue

            for sani_fun in ["atoi","atof", "strcmp", "strncmp", "acosNvramConfig_match"]:
                if sani_fun in visited_fnctions:
                    sanitization_by_function_Flag = True
                    break

            if len(error_messges) > 0:
                sanitization_verified_Flag = True

            if checking_time > 0:
                checking_time_Falg = True

            if checking_time == -1 or fail2captureConditionsTime > 0:
                Mayb_Sanitized_Flage = True

            if function_contianing_Sink not in Finding_dict:
                Finding_dict[function_contianing_Sink] = [Sink_name]
            else:
                Finding_dict[function_contianing_Sink].append(Sink_name)

            
            if sanitization_by_function_Flag or sanitization_verified_Flag or checking_time_Falg or Mayb_Sanitized_Flage:
                continue
            
            
            
            
            
            
            
            
            
            #if taint_source!=tainted_source_function:#"get_cgi" :
            #    continue

            b0=b0.strip()
            if b0== "not_static_string" or  b1== "not_static_string":
                continue
            index=0
            while b0 in sub_dict_list[index] :
                #sub_dict_list.append({})
                index+=1
                if len(sub_dict_list)<= index :
                    sub_dict_list.append({})
                #index+=1
                #break
            visited_func=elements[-4].split(":")[1]
            sub_dict_list[index][b0]=(b1,source_name,target_name,taint_source,Sink_name,source_insr_addr,sink_insr_add,os.path.basename(file),path,visited_func)
            '''
            if  b0 not in sub_dict:
                #sub_dict[b0]=(b1,target_name,taint_source,Sink_name)
                sub_dict[b0]=(b1,source_name,target_name,taint_source,Sink_name,source_insr_addr,sink_insr_add,os.path.basename(file))
                #sub_dict[b0]=[(b1,source_name,target_name,taint_source,Sink_name,source_insr_addr,sink_insr_add,os.path.basename(file))]
            
            elif  b0 not in sub_dict_1:
                sub_dict_1[b0]=(b1,source_name,target_name,taint_source,Sink_name,source_insr_addr,sink_insr_add,os.path.basename(file))
                
            elif  b0 not in sub_dict_2:
                sub_dict_2[b0]=(b1,source_name,target_name,taint_source,Sink_name,source_insr_addr,sink_insr_add,os.path.basename(file))
            elif  b0 not in sub_dict_3:
                sub_dict_3[b0]=(b1,source_name,target_name,taint_source,Sink_name,source_insr_addr,sink_insr_add,os.path.basename(file))
                
            elif  b0 not in sub_dict_4:
                sub_dict_4[b0]=(b1,source_name,target_name,taint_source,Sink_name,source_insr_addr,sink_insr_add,os.path.basename(file))
            elif  b0 not in sub_dict_5:
                sub_dict_5[b0]=(b1,source_name,target_name,taint_source,Sink_name,source_insr_addr,sink_insr_add,os.path.basename(file))
            
            #else:
            #    sub_dict[b0].append((b1,source_name,target_name,taint_source,Sink_name,source_insr_addr,sink_insr_add,os.path.basename(file)))
            '''
        except Exception as e:
            continue
            print(line)
            #print(elements[-4])
            raise e
            continue
            
            print(e)
            print(file)
            raise e
    #print(sub_dict)
    return sub_dict_list
    #return [sub_dict,sub_dict_1,sub_dict_2,sub_dict_3,sub_dict_4]
         






SRCs={}
SNKS={}

def level_up(data_dict, get2set_dict,keyword,target_name,source_name,taint_source,taint_sink, extra_tokens_dict,survived_taint_sources):
    #back_track_list=[(keyword,target_name,source_name,taint_source,taint_sink)]
    back_track_list=[(keyword,source_name,target_name,taint_source,taint_sink)]
    templist=[]
    def check(phrase) :
        #print(phrase)
        for  sub_dict in get2set_dict:
             if phrase in sub_dict :#or   phrase in extra_tokens_dict:# and phrase!= sub_dict[phrase][0]:
                    #print(sub_dict[phrase])
                    #print("###")
                    #taint_source=sub_dict[phrase][2]
                    #,"acosNvramConfig_read"
                    taint_source=sub_dict[phrase][3]
                    if (keyword in extra_tokens_dict) and taint_source in survived_taint_sources or  taint_source in ["sub_1d170","NK_query_entry_get","webGetVarString","cJSON_GetObjectItem","websGetVar","sub_42af24",'sub_42a978',"get_cgi", "fgets"]:# or taint_source not in SOURCES:# "getenv"
                        back_track_list.append((phrase, "-->",sub_dict[phrase]))
                        return True
                    
                    elif phrase !=sub_dict[phrase][0] and (phrase, "-->",sub_dict[phrase]) not in templist:
                        templist.append((phrase, "-->",sub_dict[phrase]))
                        #print((phrase, "-->",sub_dict[phrase]))
                        check(sub_dict[phrase][0] )
            #elif phrase in extra_tokens_dict:
        return False
                
                
    flag= check(keyword)
    return flag,back_track_list
                                    


def get_extra_tokens(sample_name,directory="extracted_keywords"):
    json_file=open(f'{directory}/{sample_name}.json')
    extra_Tokens = json.load(json_file)
    extra_tokens_dict={}
    for k,v in extra_Tokens.items():
        for token in v:
            if token not in extra_tokens_dict:
                extra_tokens_dict[token]=[k]
            elif k not in extra_tokens_dict[token] :
                extra_tokens_dict[token].append(k)
                
    return extra_tokens_dict
            
    




from collections import Counter

def get_top_keywords(keywords, top_n=3, threshold_percentage=10):
    # Counting the frequency of each keyword
    frequency = Counter(keywords)

    # Finding the top N most common keywords
    top_keywords = frequency.most_common(top_n)

    # Calculate total occurrences of all keywords
    total_occurrences = sum(frequency.values())

    # Filter based on threshold percentage if provided
    if threshold_percentage is not None:
        top_keywords = [(keyword, count) for keyword, count in top_keywords 
                        if (count / total_occurrences) * 100 >= threshold_percentage]

    return top_keywords





def calculate_grouped_alerts_list_flg(grouped_alerts_list):
    #grouped_alerts_list[(source_insr_addr,sink_insr_add)].append(elements) 
    grouped_alerts_list_flg={}
    index=0
    for k, v in grouped_alerts_list.items() :
        
        index+=1
        #print("index =",index,"  ",k, "-->",len(v))
        #if index >10:
        #    break
        for elements in v:
                        interProcedural_Flag=False
                        checking_time_Falg=False
                        Mayb_Sanitized_Flage=False
                        sanitization_verified_Flag=False
                        sanitization_by_comparison_to_constatnt_Flag=False
                        sanitization_by_function_Flag=False
                        
                        Not_Sanitized_flag=False # to check that there is a clear path
                        ci_flag=False
                        bof_flag=False
                        length_flag=False

                        try: # row.iloc[col_index]
                            #elements=line.split(',')
                            target_name=elements.iloc[1].split(":")[1].strip()
                            source_name= elements.iloc[2].split(":")[1].strip()
                            taint_source=elements.iloc[5].split(":")[1].strip()
                            Sink_name=taint_sink=elements.iloc[8].split(":")[1].strip()
                            checking_time= int(elements.iloc[9].split(":")[1].strip())    #----------------------------------
                            fail2captureConditionsTime=int(elements.iloc[12].split(":")[1].strip())
                            source_insr_addr= elements.iloc[3].split(":")[1].strip()
                            sink_insr_add  = elements.iloc[6].split(":")[1].strip()
                            function_contianing_Sink  = elements.iloc[7].split(":")[1].strip()
                            keyword= elements.iloc[16].split(":")[1].strip() #if ":" in elements[-1] else
                            
                            b0=b1=keyword#=elements[-1].split(":")[1].strip()
                            scnd_target_name=elements.iloc[7].split(":")[1].strip()
                            
                            if (source_insr_addr,sink_insr_add) not in grouped_alerts_list:
                                grouped_alerts_list[(source_insr_addr,sink_insr_add)]  =[]
                            grouped_alerts_list[(source_insr_addr,sink_insr_add)].append(elements)    
                            
                            if taint_source in ["strtok","strchr","atoi","strspn","strtol","fork","rand","malloc"]:#"getenv",
                                continue
                            slash_X_flag=False    
                            
                            if  taint_source not in SOURCES and "\\" in keyword :
                                continue
                            #print(Sink_name)
                            if Sink_name.strip() in ['system', '___system', "_system",'bstar_system', 'popen', 'doSystemCmd', 'doShell', 'twsystem', 'CsteSystem', 'cgi_deal_popen', 'ExecShell', 'exec_shell_popen', 'exec_shell_popen_str','wl_exec_cmd','execve', "execl", "_eval", "eval", "sh", "send", "execlp","doSystem"]:
                                ci_flag=True
                            else:
                                bof_flag=True
                            #print(elements)
                           
                            #if slash_X_flag:
                            #    continue
                            
                            #allerts_Number+=1
                            
                            if  source_name!=scnd_target_name :
                                #print (line)
                                interProcedural_Flag=True
                            
                            
                            # conditions_str:r0@(r0<4> != 0x1<32>)#r0@(r0<4> != 0x1<32>)#r0@(r0<4> <= 0x2<32>) 
                            conditions_str= elements.iloc[10].split(":")[1].strip()
                            
                            #visited_fnctions= elements.iloc[11].split(":")[1].strip()
                            visited_fnctions=elements.iloc[11].split(":")[1].strip().split("#")
                            #fail2captureConditionsTime= elements[12].split(":")[1].strip()
                            error_messges_str= elements.iloc[13].split(":")[1].strip() if len(elements.iloc[13].strip())>0   else ""
                            # str_length_visited_function 
                            str_length_visited_function=  elements.iloc[14].split(":")[1].strip()
                            if len(str_length_visited_function) >0 :
                                str_length_visited_function_list=str_length_visited_function.split('#')
                                for str_length in str_length_visited_function_list:
                                    tmp_length=int(str_length.split('*')[1].strip())
                                    if tmp_length<200:
                                        length_flag=True
                                        break
                                    
                                    
                            #path= : 0x17380#0x17380#0x1719c#0x17178 , keyword: SERVER_ID  
                            
                            if keyword== "empty_function_parameter" or  keyword== "empty_global" or keyword== "not_static_string" :
                                continue
                           
                            #ontinue
                            if len(error_messges_str)>0:
                                error_messges=error_messges_str.split("#")
                            else:
                                error_messges=""
                            if len(conditions_str) >0:
                                conditions= conditions_str.split("#")
                                operands=[]
                                integers_list=[]
                                for con in conditions:
                                    math=""
                                    if "!=" in con :
                                        math="!="
                                    elif "==" in con :
                                        math="=="
                                    elif "<=" in con :
                                        math="<="
                                    elif "!=" in con :
                                        math="!4"
                                    elif ">=" in con :
                                        math=">="
                                    elif " <" in con :
                                        math=" <"
                                    elif " >" in con :
                                        math=" >"
                                    if "<s"  in con :
                                        math="<s"
                                    if "<=s" in con:
                                        math="<=s"
                                    parts = con.split(math)
                                    #print(math,parts,parts[1][:-5] if '<32>' in parts[1] or '<63>' in parts[1] else parts[1][:-4])
                                    if '<32>' in parts[1] or '<63>' in parts[1]  :
                                        int_value=parts[1][:-5]
                                        try:
                                            integers_list.append(int(int_value,16))
                                        except Exception as e:
                                            # 'r3@(r3<4> != ((t46) ? (0x2a<32>)'
                                            if "?" in int_value:
                                                parts= int_value.split("?")
                                                if '<32>' in parts[1] or '<63>' in parts[1]  :
                                                    int_value=parts[1][:-5]
                                                    integers_list.append(int(int_value,16))
                                        #print(math,parts, int(int_value,16))
                                    else:
                                        operand=  parts[1][:-4]
                                        operands.append(operand)
                                        #print(math,parts, operand )        

                                sum_integers=sum(integers_list)
                                if (len(integers_list)> 0 and sum_integers >0)  or len(operands)>0:
                                        #it is a sanitization
                                        #sanitization_verified_counter+=1
                                        sanitization_verified_Flag=True
                                        sanitization_by_comparison_to_constatnt_Flag=True
                                elif sum_integers==0 :
                                    #we need to anlayis the error meddeges
                                    if len(error_messges)>0:
                                        #sanitization_verified_counter+=1
                                        sanitization_verified_Flag=True
                                        sanitization_by_function_Flag=True
                                        
                            #print("--------------------------")
                            #continue
                            
                            for sani_fun in ["atoi","atof","strcmp","strncmp","stricmp","acosNvramConfig_match"] :
                                if sani_fun in visited_fnctions:
                                    sanitization_by_function_Flag=True
                                    break
                            
                            if len(error_messges)>0:
                                sanitization_verified_Flag=True
                            
                            
                            if checking_time >0  :
                                checking_time_Falg=True
                                
                            if  checking_time==-1 or fail2captureConditionsTime >0 :
                                Mayb_Sanitized_Flage=True

                            

                            path_type=3
                            #visited_fnctions=elements[-3].split(":")[1].strip().split("#")
                            b0=b1=keyword#=elements[-1].split(":")[1].strip()
                            scnd_target_name=elements.iloc[7].split(":")[1].strip()
                            #print(sink_insr_add)
                            flag=False
                            #addr= hex(int(sink_insr_add,16)-1 )        
                            if 1==1:        
                                    if  checking_time >0 or sanitization_verified_Flag:
                                        Not_Sanitized_flag=True
                                        
                                    if checking_time_Falg : 
                                        Not_Sanitized_flag=True
                                        
                                    if Mayb_Sanitized_Flage :
                                        Not_Sanitized_flag=True
                                        #if 1==0 or len(str_length_visited_function)>0:
                                        #    print(str_length_visited_function,"---",Sink_name, "----" , visited_fnctions, "-->","error_messges", error_messges, "-->",keyword)
                                    
                                        
                                    if sanitization_by_comparison_to_constatnt_Flag :
                                        Not_Sanitized_flag=True
                                    if  sanitization_by_function_Flag:
                                        Not_Sanitized_flag=True
                                    
                                    if length_flag:
                                        Not_Sanitized_flag=True
                                    
                                    if   Not_Sanitized_flag : # it is true
                                        grouped_alerts_list_flg[k]=False
                                        break
                        except Exception as e:
                            print(e)
                            raise e
                            continue
                                        
        if  not Not_Sanitized_flag : # flase among all similar alerts
            grouped_alerts_list_flg[k]=False
                                        
                        
            
    return grouped_alerts_list_flg







def group_similar_alerts(myfile):
                    #myfile="/home/jovyan/firmware_vr/B_checkALL_AfterEmtaint_sanityCheck_inter_44_clinic/fd728c12a7a9ea264aef8d53e93357b06fa5eebafaccb7823bbccd1fe5f79e31_32973599/httpd.txt"
                    #grouped_alerts_list={}
                    grouped_alerts_list_Sanitized_flag={}
                    myfile = pd.read_csv(myfile, header=None , error_bad_lines=False, warn_bad_lines=False)
                    #myfile = pd.read_csv(myfile, header=None , on_bad_lines='skip')

                    # Number of columns
                    num_columns = myfile.shape[1]
                    #print(file)
                    
                    for line_number,elements in myfile.iterrows():
                        interProcedural_Flag=False
                        checking_time_Falg=False
                        Mayb_Sanitized_Flage=False
                        sanitization_verified_Flag=False
                        sanitization_by_comparison_to_constatnt_Flag=False
                        sanitization_by_function_Flag=False
                        
                        Not_Sanitized_flag=False # to check that there is a clear path
                        ci_flag=False
                        bof_flag=False
                        length_flag=False

                        try: # row.iloc[col_index]
                            #elements=line.split(',')
                            target_name=elements.iloc[1].split(":")[1].strip()
                            source_name= elements.iloc[2].split(":")[1].strip()
                            taint_source=elements.iloc[5].split(":")[1].strip()
                            Sink_name=taint_sink=elements.iloc[8].split(":")[1].strip()
                            checking_time= int(elements.iloc[9].split(":")[1].strip())    #----------------------------------
                            fail2captureConditionsTime=int(elements.iloc[12].split(":")[1].strip())
                            source_insr_addr= elements.iloc[3].split(":")[1].strip()
                            sink_insr_add  = elements.iloc[6].split(":")[1].strip()
                            function_contianing_Sink  = elements.iloc[7].split(":")[1].strip()
                            keyword= elements.iloc[16].split(":")[1].strip() #if ":" in elements[-1] else
                            
                            b0=b1=keyword#=elements[-1].split(":")[1].strip()
                            scnd_target_name=elements.iloc[7].split(":")[1].strip()
                            
                            if (source_insr_addr,sink_insr_add) not in grouped_alerts_list_Sanitized_flag:
                                grouped_alerts_list_Sanitized_flag[(source_insr_addr,sink_insr_add)]=False 
                        
                            elif grouped_alerts_list_Sanitized_flag[(source_insr_addr,sink_insr_add)]==True:
                                    continue
                   
                    
                    
                            if 1==1:  
                                            if taint_source in ["strtok","strchr","atoi","strspn","strtol","fork","rand","malloc"]:#"getenv",
                                                continue
                                            slash_X_flag=False    

                                            if  taint_source not in SOURCES and "\\" in keyword :
                                                continue
                                            #print(Sink_name)
                                            if Sink_name.strip() in ['system', '___system', "_system",'bstar_system', 'popen', 'doSystemCmd', 'doShell', 'twsystem', 'CsteSystem', 'cgi_deal_popen', 'ExecShell', 'exec_shell_popen', 'exec_shell_popen_str','wl_exec_cmd','execve', "execl", "_eval", "eval", "sh", "send", "execlp","doSystem"]:
                                                ci_flag=True
                                            else:
                                                bof_flag=True
                                            #print(elements)

                                            #if slash_X_flag:
                                            #    continue

                                            #allerts_Number+=1

                                            if  source_name!=scnd_target_name :
                                                #print (line)
                                                interProcedural_Flag=True


                                            # conditions_str:r0@(r0<4> != 0x1<32>)#r0@(r0<4> != 0x1<32>)#r0@(r0<4> <= 0x2<32>) 
                                            conditions_str= elements.iloc[10].split(":")[1].strip()

                                            #visited_fnctions= elements.iloc[11].split(":")[1].strip()
                                            visited_fnctions=elements.iloc[11].split(":")[1].strip().split("#")
                                            #fail2captureConditionsTime= elements[12].split(":")[1].strip()
                                            error_messges_str= elements.iloc[13].split(":")[1].strip() if len(elements.iloc[13].strip())>0   else ""
                                            # str_length_visited_function 
                                            str_length_visited_function=  elements.iloc[14].split(":")[1].strip()
                                            if len(str_length_visited_function) >0 :
                                                str_length_visited_function_list=str_length_visited_function.split('#')
                                                for str_length in str_length_visited_function_list:
                                                    tmp_length=int(str_length.split('*')[1].strip())
                                                    if tmp_length<200:
                                                        length_flag=True
                                                        break


                                            #path= : 0x17380#0x17380#0x1719c#0x17178 , keyword: SERVER_ID  

                                            if keyword== "empty_function_parameter" or  keyword== "empty_global" or keyword== "not_static_string" :
                                                continue

                                            #ontinue
                                            if len(error_messges_str)>0:
                                                error_messges=error_messges_str.split("#")
                                            else:
                                                error_messges=""
                                            if len(conditions_str) >0:
                                                conditions= conditions_str.split("#")
                                                operands=[]
                                                integers_list=[]
                                                for con in conditions:
                                                    math=""
                                                    if "!=" in con :
                                                        math="!="
                                                    elif "==" in con :
                                                        math="=="
                                                    elif "<=" in con :
                                                        math="<="
                                                    elif "!=" in con :
                                                        math="!4"
                                                    elif ">=" in con :
                                                        math=">="
                                                    elif " <" in con :
                                                        math=" <"
                                                    elif " >" in con :
                                                        math=" >"
                                                    if "<s"  in con :
                                                        math="<s"
                                                    if "<=s" in con:
                                                        math="<=s"
                                                    parts = con.split(math)
                                                    #print(math,parts,parts[1][:-5] if '<32>' in parts[1] or '<63>' in parts[1] else parts[1][:-4])
                                                    if '<32>' in parts[1] or '<63>' in parts[1]  :
                                                        int_value=parts[1][:-5]
                                                        try:
                                                            integers_list.append(int(int_value,16))
                                                        except Exception as e:
                                                            # 'r3@(r3<4> != ((t46) ? (0x2a<32>)'
                                                            if "?" in int_value:
                                                                parts= int_value.split("?")
                                                                if '<32>' in parts[1] or '<63>' in parts[1]  :
                                                                    int_value=parts[1][:-5]
                                                                    integers_list.append(int(int_value,16))
                                                        #print(math,parts, int(int_value,16))
                                                    else:
                                                        operand=  parts[1][:-4]
                                                        operands.append(operand)
                                                        #print(math,parts, operand )        

                                                sum_integers=sum(integers_list)
                                                if (len(integers_list)> 0 and sum_integers >0)  or len(operands)>0:
                                                        #it is a sanitization
                                                        #sanitization_verified_counter+=1
                                                        sanitization_verified_Flag=True
                                                        sanitization_by_comparison_to_constatnt_Flag=True
                                                elif sum_integers==0 :
                                                    #we need to anlayis the error meddeges
                                                    if len(error_messges)>0:
                                                        #sanitization_verified_counter+=1
                                                        sanitization_verified_Flag=True
                                                        sanitization_by_function_Flag=True

                                            #print("--------------------------")
                                            #continue

                                            for sani_fun in ["atoi","atof","strcmp","strncmp","stricmp","acosNvramConfig_match"] :
                                                if sani_fun in visited_fnctions:
                                                    sanitization_by_function_Flag=True
                                                    break

                                            if len(error_messges)>0:
                                                sanitization_verified_Flag=True


                                            if checking_time >0  :
                                                checking_time_Falg=True

                                            if  checking_time==-1 or fail2captureConditionsTime >0 :
                                                Mayb_Sanitized_Flage=True



                                            path_type=3
                                            #visited_fnctions=elements[-3].split(":")[1].strip().split("#")
                                            b0=b1=keyword#=elements[-1].split(":")[1].strip()
                                            scnd_target_name=elements.iloc[7].split(":")[1].strip()
                                            #print(sink_insr_add)
                                            flag=False
                                            #addr= hex(int(sink_insr_add,16)-1 )        
                                            if 1==1:        
                                                    if  checking_time >0 or sanitization_verified_Flag:
                                                        Not_Sanitized_flag=True

                                                    if checking_time_Falg : 
                                                        Not_Sanitized_flag=True

                                                    if Mayb_Sanitized_Flage :
                                                        Not_Sanitized_flag=True
                                                        #if 1==0 or len(str_length_visited_function)>0:
                                                        #    print(str_length_visited_function,"---",Sink_name, "----" , visited_fnctions, "-->","error_messges", error_messges, "-->",keyword)


                                                    if sanitization_by_comparison_to_constatnt_Flag :
                                                        Not_Sanitized_flag=True
                                                    if  sanitization_by_function_Flag:
                                                        Not_Sanitized_flag=True

                                                    if length_flag:
                                                        Not_Sanitized_flag=True

                                                    if  Not_Sanitized_flag : # it is true
                                                        grouped_alerts_list_Sanitized_flag[(source_insr_addr,sink_insr_add)]=True
                                                        continue
                                        

                            
                            
                        except Exception as e:
                                            print(e)
                                            #raise e
                                            continue



                    return grouped_alerts_list_Sanitized_flag



















detailedOutput_folder="Octopus_On_our_dataset_detailedOutput/"
if not os.path.exists(detailedOutput_folder ):
    os.mkdir(detailedOutput_folder)


#jsonFiles_directory="/home/jovyan/firmware_vr/result_data/"
OurTool_Result_directory="B_checkALL_AfterEmtaint_sanityCheck_inter_44_clinic/"
csv_file=open("R_2_ourdaset_Ci_BoF_C_checkALL_AfterEmtaint_sanityCheck_inter_44_clinic.csv","w") #Ci_BoF_D_baseAddress_time_fast_sanityCheck_inter_44_SaTC_experiments_clinic #transative_A_checkALL_AfterEmtaint_clinic_sanitization_After_emtaint
csv_file.write(f'Firmware, binary_file, Candidate_number, unique_Candidate, jsonfile,checking_time_Counter, sanitization_by_comparison_to_constatnt_Counter, sanitization_by_function_Counter, Mayb_Sanitized, direct_Number,indirect_Number,Clean_Candidates, allerts_Number, mising_keyword_Number,binarySampleName,interProcedural,CI,BoF,transitive_counter \n')

missed_file=open("missed.csv","w")
missed_incidiences_folder="missed_incidiences/" 
if not os.path.exists(missed_incidiences_folder ):
    os.mkdir(missed_incidiences_folder)
all_casses=0







absolute_directory_name=OurTool_Result_directory.split("/")[-1]
counter=0
csv_file_location=f'visited_function_Analysis_{OurTool_Result_directory}/' 
if not os.path.exists(csv_file_location ):
    os.mkdir(csv_file_location)



layered_csv_file=open(csv_file_location+"layered_"+absolute_directory_name+"_VisitedFunction_with_onlineChicking_ourdataset_alerts_statics.csv",'w')
layered_csv_file.write("firmware,Candidate_Paths,Direct,Indirect,All_Candidate,InterProcedural,Mising_keyword,\n")



inspected_samples=sorted(os.listdir(OurTool_Result_directory))
headers_name="function_name,order,id,checking_time,source_name,sink_name,path_type,nvram_get_key,nvram_set_key,binary_file_name,target_function_name,source_insr_addr,sink_insr_add\n"



for binarySampleName in os.listdir(OurTool_Result_directory):
                
            
                
                
                if binarySampleName not in ["cb7dae6be12cf33d2ab928d9873becfa04791f85d8ceb7d276523655c93cab5a_7803904",
                                            "fd728c12a7a9ea264aef8d53e93357b06fa5eebafaccb7823bbccd1fe5f79e31_32973599",
                                            "852031776c09f8152c90496f2c3fac85b46a938d20612d7fc03eea8aab46f23e_7746560", 
                                            "fcf656ca0b892b33f7ca2182bb53407c0510a5c11c835db05b33915640fbb255_5896137", 
                                            "658d8b28a9b30a4bc5964071cae7c99deaf20b76bb942c017daf376861b8baf2_48566297", 
                                            "188b2e7901e9a9bdd3ae23bf32c314993f61882d5a33ef142fd33568e6529ece_31728435",
                                            "e577a764d858382abb740315171bc12206a805af3b4ab376b3a3f6db4dfff268_5433551",
                                            ""
                                            ]:
                    continue
                
                print(binarySampleName)
                
                    
                
                
                
                printed_candiate_counter=1
                
                All_taint_sources=[]
                vulnerable_fucntions=[]
                for result_file in os.listdir( f'{OurTool_Result_directory}{binarySampleName}'):
                    
                    #if "error" in result_file  or ".ipynb_checkpoints" in result_file  or "visited" in result_file:
                    if "error" in result_file  or ".ipynb_checkpoints" in result_file or "get2set" in result_file  or "visited" in result_file:
                        continue
                    #result_file= "Result_file.txt"
                    chosen_file=result_file
                    Finding_dict={}
                    file_path=myfile= f'{OurTool_Result_directory}{binarySampleName}/{result_file}' 
                    if not(  os.path.exists(file_path) and os.path.getsize(file_path) > 0  ) :
                        continue
                        
                    # Reading the CSV file into a DataFrame
                    myfile = pd.read_csv(myfile, header=None , error_bad_lines=False, warn_bad_lines=False)
                    #myfile = pd.read_csv(myfile, header=None , on_bad_lines='skip')

                    
                    for line_number,elements in myfile.iterrows():
                        
                        try: 
                            target_name=elements.iloc[1].split(":")[1].strip()
                            source_name= elements.iloc[2].split(":")[1].strip()
                            taint_source=elements.iloc[5].split(":")[1].strip()
                            Sink_name=taint_sink=elements.iloc[8].split(":")[1].strip()
                            checking_time= int(elements.iloc[9].split(":")[1].strip())    #----------------------------------
                            fail2captureConditionsTime=int(elements.iloc[12].split(":")[1].strip())
                            source_insr_addr= elements.iloc[3].split(":")[1].strip()
                            sink_insr_add  = elements.iloc[6].split(":")[1].strip()
                            function_contianing_Sink  = elements.iloc[7].split(":")[1].strip()
                            keyword= elements.iloc[16].split(":")[1].strip() #if ":" in elements[-1] else
                            
                            b0=b1=keyword#=elements[-1].split(":")[1].strip()
                            scnd_target_name=elements.iloc[7].split(":")[1].strip()
                            
                            if keyword== "empty_function_parameter" or  keyword== "empty_global" or keyword== "not_static_string" :
                                continue
                            
                            if taint_source in ["strtok","strchr","atoi","strspn","strtol","fork","rand","malloc"] or "Global" in taint_source:#"getenv",
                                continue
                            if taint_source not in SOURCES and scnd_target_name not in vulnerable_fucntions:
                                All_taint_sources.append(taint_source)
                                vulnerable_fucntions.append(scnd_target_name)
                            if  taint_source not in SOURCES and "\\" in keyword :
                                continue
                            
                    
                        except Exception as e:
                            print(e)
                            continue
                    
                    
                    
                # Get the three most common keywords, optionally set a threshold percentage
                top_taint_sources = get_top_keywords(All_taint_sources, 3, threshold_percentage=20)  # 10% threshold

                # Print the result
                survived_taint_sources=[]
                for keyword, count in top_taint_sources:
                    survived_taint_sources.append(keyword)
                    #print(f"{keyword}: {count}")    
                    
            
                #print(jsonfile,"--> ",binarySampleName)
                missed_file_name=binarySampleName
                missed_file=open(f'{missed_incidiences_folder}{binarySampleName}',"w") 
                #continue
                Matach_counter=0
                unique_match_list=[]
                checking_time_Counter=0
                Mayb_Sanitized_Counter=0
                sanitization_verified_counter=0
                sanitization_by_comparison_to_constatnt_Counter=0
                sanitization_by_function_Counter=0 
                
                
                
                direct_Number=0
                indirect_Number=0
                allerts_Number=0
                mising_keyword_Number=0
                interProcedural=0
                
                CI_counter=0
                BoF_counter=0
                transitive_counter=0
                length_sanitization_counter=0
                
                
                
                
                
                
                ######
                 #print(" data_dict", len(data_dict))
                get2set_dict=[]
                '''
                if binarySampleName in os.listdir("/home/jovyan/firmware_vr/Results/"):   
                    file_name="/home/jovyan/firmware_vr/Results/{0}/keyword_extract_result/detail/Prar_detail.result".format(binarySampleName)
                    extra_tokens_directory="extracted_keywords"
                elif  d in os.listdir("/home/jovyan/firmware_vr/satc_Results/"):
                    file_name="/home/jovyan/firmware_vr/satc_Results/{0}/keyword_extract_result/detail/Prar_detail.result".format(binarySampleName)
                    extra_tokens_directory="satc_extracted_keywords"

                
                '''
                extra_tokens_directory="extracted_keywords"
                extra_tokens_dict=get_extra_tokens(binarySampleName,extra_tokens_directory)
                
                
                data_dict=[]
        



                all_paths_file=open(csv_file_location+"all_paths_"+binarySampleName+".csv","w")
                all_paths_file.write(headers_name)
                

                for file in os.listdir( f'{OurTool_Result_directory}{binarySampleName}') :
                    if file.startswith("get2set"):
                        if os.path.getsize( f'{OurTool_Result_directory}{binarySampleName}/{file}' )==0:
                            continue
                        sub_dict = get_get2set_Dictionary(f'{OurTool_Result_directory}{binarySampleName}/{file}',all_paths_file=all_paths_file)
                        #for iii, item_dic in enumerate(sub_dict) :
                        #    print(file," sub_dict_{0} ".format(iii), len(item_dic) )
                        get2set_dict.extend(sub_dict)
                
                
                
                for result_file in os.listdir( f'{OurTool_Result_directory}{binarySampleName}'):
                   
                    if "error" in result_file  or ".ipynb_checkpoints" in result_file or "get2set" in result_file  or "visited" in result_file:
                        continue
                    #result_file= "Result_file.txt"
                    chosen_file=result_file
                    Finding_dict={}
                    file_path=myfile= f'{OurTool_Result_directory}{binarySampleName}/{result_file}' 
                    if not(  os.path.exists(file_path) and os.path.getsize(file_path) > 0  ) :
                        continue
                        
                    
                    ######  here the groupping happened
                    grouped_alerts_list_Sanitized_flag=group_similar_alerts(myfile)
                    
                    
                    #######
                    
                    
                    # Reading the CSV file into a DataFrame
                    myfile = pd.read_csv(myfile, header=None , error_bad_lines=False, warn_bad_lines=False)
                    #myfile = pd.read_csv(myfile, header=None , on_bad_lines='skip')

                    # Number of columns
                    num_columns = myfile.shape[1]
                    #print(file)
                    
                    for line_number,elements in myfile.iterrows():
                        interProcedural_Flag=False
                        checking_time_Falg=False
                        Mayb_Sanitized_Flage=False
                        sanitization_verified_Flag=False
                        sanitization_by_comparison_to_constatnt_Flag=False
                        sanitization_by_function_Flag=False
                        
                        Not_Sanitized_flag=False # to check that there is a clear path
                        ci_flag=False
                        bof_flag=False
                        length_flag=False

                        try: # row.iloc[col_index]
                            #elements=line.split(',')
                            target_name=elements.iloc[1].split(":")[1].strip()
                            source_name= elements.iloc[2].split(":")[1].strip()
                            taint_source=elements.iloc[5].split(":")[1].strip()
                            Sink_name=taint_sink=elements.iloc[8].split(":")[1].strip()
                            checking_time= int(elements.iloc[9].split(":")[1].strip())    #----------------------------------
                            fail2captureConditionsTime=int(elements.iloc[12].split(":")[1].strip())
                            source_insr_addr= elements.iloc[3].split(":")[1].strip()
                            sink_insr_add  = elements.iloc[6].split(":")[1].strip()
                            function_contianing_Sink  = elements.iloc[7].split(":")[1].strip()
                            keyword= elements.iloc[16].split(":")[1].strip() #if ":" in elements[-1] else
                            
                            b0=b1=keyword#=elements[-1].split(":")[1].strip()
                            scnd_target_name=elements.iloc[7].split(":")[1].strip()
                            
                            
                            
                            if taint_source in ["strtok","strchr","atoi","strspn","strtol","fork","rand","malloc"]:#"getenv",
                                continue
                            slash_X_flag=False    
                            
                            if  taint_source not in SOURCES and "\\" in keyword :
                                continue
                            #print(Sink_name)
                            if Sink_name.strip() in ['system', '___system', "_system",'bstar_system', 'popen', 'doSystemCmd', 'doShell', 'twsystem', 'CsteSystem', 'cgi_deal_popen', 'ExecShell', 'exec_shell_popen', 'exec_shell_popen_str','wl_exec_cmd','execve', "execl", "_eval", "eval", "sh", "send", "execlp","doSystem"]:
                                ci_flag=True
                            
                            if  Sink_name.strip() in ["strcpy","strcat","sprintf","snprintf","sscanf"]:
                                bof_flag=True
                            else:
                                bof_flag=True
                            #print(elements)
                           
                            #if slash_X_flag:
                            #    continue
                            
                            allerts_Number+=1
                            
                            if  source_name!=scnd_target_name :
                                #print (line)
                                interProcedural_Flag=True
                            
                            
                            # conditions_str:r0@(r0<4> != 0x1<32>)#r0@(r0<4> != 0x1<32>)#r0@(r0<4> <= 0x2<32>) 
                            conditions_str= elements.iloc[10].split(":")[1].strip()
                            
                            #visited_fnctions= elements.iloc[11].split(":")[1].strip()
                            visited_fnctions=elements.iloc[11].split(":")[1].strip().split("#")
                            #fail2captureConditionsTime= elements[12].split(":")[1].strip()
                            error_messges_str= elements.iloc[13].split(":")[1].strip() if len(elements.iloc[13].strip())>0   else ""
                            # str_length_visited_function 
                            str_length_visited_function=  elements.iloc[14].split(":")[1].strip()
                            if len(str_length_visited_function) >0 :
                                str_length_visited_function_list=str_length_visited_function.split('#')
                                for str_length in str_length_visited_function_list:
                                    tmp_length=int(str_length.split('*')[1].strip())
                                    if tmp_length<200:
                                        length_flag=True
                                        break
                                    
                                    
                            #path= : 0x17380#0x17380#0x1719c#0x17178 , keyword: SERVER_ID  
                            
                            if keyword== "empty_function_parameter" or  keyword== "empty_global" or keyword== "not_static_string" :
                                continue
                           
                            #ontinue
                            if len(error_messges_str)>0:
                                error_messges=error_messges_str.split("#")
                            else:
                                error_messges=""
                            if len(conditions_str) >0:
                                conditions= conditions_str.split("#")
                                operands=[]
                                integers_list=[]
                                for con in conditions:
                                    math=""
                                    if "!=" in con :
                                        math="!="
                                    elif "==" in con :
                                        math="=="
                                    elif "<=" in con :
                                        math="<="
                                    elif "!=" in con :
                                        math="!4"
                                    elif ">=" in con :
                                        math=">="
                                    elif " <" in con :
                                        math=" <"
                                    elif " >" in con :
                                        math=" >"
                                    if "<s"  in con :
                                        math="<s"
                                    if "<=s" in con:
                                        math="<=s"
                                    parts = con.split(math)
                                    #print(math,parts,parts[1][:-5] if '<32>' in parts[1] or '<63>' in parts[1] else parts[1][:-4])
                                    if '<32>' in parts[1] or '<63>' in parts[1]  :
                                        int_value=parts[1][:-5]
                                        try:
                                            integers_list.append(int(int_value,16))
                                        except Exception as e:
                                            # 'r3@(r3<4> != ((t46) ? (0x2a<32>)'
                                            if "?" in int_value:
                                                parts= int_value.split("?")
                                                if '<32>' in parts[1] or '<63>' in parts[1]  :
                                                    int_value=parts[1][:-5]
                                                    integers_list.append(int(int_value,16))
                                        #print(math,parts, int(int_value,16))
                                    else:
                                        operand=  parts[1][:-4]
                                        operands.append(operand)
                                        #print(math,parts, operand )        

                                sum_integers=sum(integers_list)
                                if (len(integers_list)> 0 and sum_integers >0)  or len(operands)>0:
                                        #it is a sanitization
                                        #sanitization_verified_counter+=1
                                        sanitization_verified_Flag=True
                                        sanitization_by_comparison_to_constatnt_Flag=True
                                elif sum_integers==0 :
                                    #we need to anlayis the error meddeges
                                    if len(error_messges)>0:
                                        #sanitization_verified_counter+=1
                                        sanitization_verified_Flag=True
                                        sanitization_by_function_Flag=True
                                        
                            #print("--------------------------")
                            #continue
                            
                            for sani_fun in ["atoi","atof","strcmp","strncmp","stricmp","acosNvramConfig_match"] :
                                if sani_fun in visited_fnctions:
                                    sanitization_by_function_Flag=True
                                    break
                            
                            if len(error_messges)>0:
                                sanitization_verified_Flag=True
                            
                            
                            if checking_time >0  :
                                checking_time_Falg=True
                                
                            if  checking_time==-1 or fail2captureConditionsTime >0 :
                                Mayb_Sanitized_Flage=True

                            if function_contianing_Sink not in Finding_dict:
                                Finding_dict[function_contianing_Sink]=[Sink_name]
                            else:
                                Finding_dict[function_contianing_Sink].append(Sink_name)

                            path_type=3
                            #visited_fnctions=elements[-3].split(":")[1].strip().split("#")
                            b0=b1=keyword#=elements[-1].split(":")[1].strip()
                            scnd_target_name=elements.iloc[7].split(":")[1].strip()
                            #print(sink_insr_add)
                            flag=False
                            addr= hex(int(sink_insr_add,16)-1 )        
                            if not flag:
                                if  addr not in unique_match_list:
                                    
                                    #if len(str_length_visited_function)>0 and checking_time_Falg:
                                    #    print(str_length_visited_function,"---",Sink_name, "----" , visited_fnctions, "-->",checking_time_Falg, "--sanitization_by_comparison_to_constatnt_Flag", sanitization_by_comparison_to_constatnt_Flag,"--",keyword)
                                    if  checking_time >0 or sanitization_verified_Flag:
                                        sanitization_verified_counter+=1
                                        Not_Sanitized_flag=True
                                        
                                    if checking_time_Falg : 
                                        checking_time_Counter +=1
                                        Not_Sanitized_flag=True
                                        
                                    if Mayb_Sanitized_Flage :
                                        Mayb_Sanitized_Counter +=1
                                        Not_Sanitized_flag=True
                                        #if 1==0 or len(str_length_visited_function)>0:
                                        #    print(str_length_visited_function,"---",Sink_name, "----" , visited_fnctions, "-->","error_messges", error_messges, "-->",keyword)
                                    
                                        
                                    if sanitization_by_comparison_to_constatnt_Flag :
                                        sanitization_by_comparison_to_constatnt_Counter+=1
                                        Not_Sanitized_flag=True
                                    if  sanitization_by_function_Flag:
                                        sanitization_by_function_Counter+=1 
                                        Not_Sanitized_flag=True
                                    
                                    if length_flag:
                                        length_sanitization_counter+=1
                                        Not_Sanitized_flag=True
                                    
                                    if  not Not_Sanitized_flag and not grouped_alerts_list_Sanitized_flag[(source_insr_addr,sink_insr_add)] :
                                        unique_match_list.append(addr)
                                        #print("taint_source=",taint_source,"--str_length_visited_function=",str_length_visited_function,"---",Sink_name, "----" , visited_fnctions, "-->","error_messges", error_messges, "-->",keyword)
                                        
                                        
                                        if (keyword in extra_tokens_dict) and ( taint_source  in survived_taint_sources or taint_source in ["sub_1d170","NK_query_entry_get","webGetVarString","cJSON_GetObjectItem","websGetVar","sub_42af24",'sub_42a978',"get_cgi","fgets"]):# or taint_source not in SOURCES ):# "getenv", # taint_sink in  SINKS :
                                            flag=keyword in extra_tokens_dict
                                            direct_Number+=1
                                            vul_type=""
                                            if interProcedural_Flag:
                                                interProcedural+=1
                                            
                                            if ci_flag :
                                                CI_counter+=1
                                                vul_type="system"
                                            elif bof_flag:
                                                BoF_counter+=1
                                                vul_type="overflow"
                                                #print(str_length_visited_function)#,elements)
                                            
                                            if 1==1:# binarySampleName =="R7000P-v1.3.0.8":
                                                ddd=0
                                                '''
                                                print (flag  , " direct ", keyword, " --> ", result_file , "   ")
                                                print("taint_source=",taint_source,"---",Sink_name, "----" , visited_fnctions, "-->",keyword)
                                                print("--hh-----")
                                                '''
                                                #detailedOutput.write(f'{flag}  ,  direct , keyword={keyword},  --> ,result_file= {result_file} ,    \n')
                                                #detailedOutput.write(f'->, {elements} \n\n')
                                                #detailedOutput.write(f'taint_source={taint_source},---,Sink_name={Sink_name}, ---- , visited_fnctions={visited_fnctions}, -->,keyword={keyword}, \n')
                                                #detailedOutput.write("------------------------- \n")
                                                
                                                
                                                
                                                original_path={"id":printed_candiate_counter,"binary": result_file[:-4],"target_name":elements.iloc[1].split(':')[1],"Direction":"direct" ,"Transative":None,"interProcedural":interProcedural_Flag,
                                                                  "basic_block_sequence": elements.iloc[15].split(':')[1],
                                                                   "visited_fnctions": elements.iloc[11],
                                                                  "source":{
                                                                    "address": elements.iloc[3].split(':')[1],#['source_insr_addr '],# 0x0000990c,
                                                                    "function_name": elements.iloc[5].split(':')[1],#['taint_Source'], #acosNvramConfig_get
                                                                    "type": "ToDo",
                                                                    "keyword": elements.iloc[16].split(':')[1]#"iserver_remote_passcode"
                                                                  },
                                                                  "sink":{ "address": elements.iloc[6].split(':')[1],#['sink_insr_add'],# "" # TODO
                                                                            "function_name": elements.iloc[8].split(':')[1],#['taint_Sink'],# system
                                                                            "type": vul_type,
                                                                            "keyword":None
                                                                          }


                                                                }
                                                    
                                                #detailedOutput.write(f'\n{printed_candiate_counter} \n') 
                                                #detailedOutput.write( f'\n Original_path{original_path} \n\n'   )
                                                #detailedOutput.write("\n*******************************************\n")
                                                #if vul_type=="system":
                                                #        continue
                                                if not os.path.exists(f'{detailedOutput_folder}{binarySampleName}'  ):
                                                    os.mkdir(f'{detailedOutput_folder}{binarySampleName}')
                                                detailedOutput=open(f'{detailedOutput_folder}{binarySampleName}/{printed_candiate_counter}.ndjson',"w")
                                                json_string = json.dumps(original_path, ensure_ascii=True)
                                                detailedOutput.write(json_string + '\n')
                                                detailedOutput.close()
                                                
                                                #json.dump(original_path, detailedOutput)
                                                #detailedOutput.write('\n')
                                                printed_candiate_counter+=1


                                        else:
                                            try:
                                                flag,back_track_list=level_up(data_dict, get2set_dict,keyword,target_name,source_name,taint_source,taint_sink,extra_tokens_dict,survived_taint_sources)
                                                if flag:
                                                    vul_type=""
                                                    indirect_Number+=1
                                                    Transative_flag=False
                                                    if len(back_track_list) >2:
                                                        transitive_counter+=1
                                                        Transative_flag=True
                                                    if interProcedural_Flag:
                                                        interProcedural+=1
                                                    if ci_flag :
                                                        CI_counter+=1
                                                        vul_type="system"
                                                    elif bof_flag:
                                                        BoF_counter+=1
                                                        vul_type="overflow"
                                                        
                                                    
                                                    '''
                                                    print (" In_direct ", keyword,"-> ",d ," --> ", file , "   ") 
                                                    print("->", line)
                                                    print(back_track_list)
                                                    print("*************")
                                                    '''
                                                    #detailedOutput.write(f' In_direct ,result_file={result_file[:-4]} ,keyword={keyword} \n')
                                                    #detailedOutput.write(f'->, {elements} \n\n')
                                                    #detailedOutput.write(f'{back_track_list} \n\n')
                                                    #if vul_type=="system":
                                                    #    continue
                                                    if not os.path.exists(f'{detailedOutput_folder}{binarySampleName}'  ):
                                                        os.mkdir(f'{detailedOutput_folder}{binarySampleName}')
                                                    detailedOutput=open(f'{detailedOutput_folder}{binarySampleName}/{printed_candiate_counter}.ndjson',"w")
                                                    original_path={"id":printed_candiate_counter,"last":"last","binary": result_file[:-4],"target_name":elements.iloc[1].split(':')[1],"Direction":"In_direct" ,"Transative":Transative_flag,"interProcedural":interProcedural_Flag,
                                                                  "basic_block_sequence": elements.iloc[15].split(':')[1],
                                                                   "visited_fnctions": elements.iloc[11],
                                                                  "source":{
                                                                    "address": elements.iloc[3].split(':')[1],#['source_insr_addr '],# 0x0000990c,
                                                                    "function_name": elements.iloc[5].split(':')[1],#['taint_Source'], #acosNvramConfig_get
                                                                    "type": "ToDo",
                                                                    "keyword": elements.iloc[16].split(':')[1]#"iserver_remote_passcode"
                                                                  },
                                                                  "sink":{ "address": elements.iloc[6].split(':')[1],#['sink_insr_add'],# "" # TODO
                                                                            "function_name": elements.iloc[8].split(':')[1],#['taint_Sink'],# system
                                                                            "type": vul_type,
                                                                            "keyword":None
                                                                          }


                                                                }
                                                    
                                                    
                                                    
                                                    #printed_candiate_counter
                                                    #detailedOutput.write(f'\n{printed_candiate_counter} \n') 
                                                    tmp_bkrack= back_track_list[1:]
                                                    tmp_bkrack.reverse()
                                                    for bi, bk_list in enumerate(tmp_bkrack):#  back_track_list):
                                                        #if bi==0:
                                                        #    continue
                                                        #print(bk_list)
                                                        sub_path={"id":printed_candiate_counter,"last":"sub","binary": bk_list[2][-3][8:-4],                                                                   
                                                                  "basic_block_sequence": bk_list[2][-2],
                                                                  "visited_fnctions":bk_list[2][-1],
                                                                  "source":{
                                                                    "address": bk_list[2][5],# 0x0000990c,
                                                                    "function_name": bk_list[2][3], #acosNvramConfig_get
                                                                    "type": "nvram",
                                                                    "keyword": bk_list[2][0]#bk_list[0]#"iserver_remote_passcode"  #bk_list[0]
                                                                  },
                                                                  "sink":{ "address": bk_list[2][6],# "" # TODO
                                                                            "function_name": bk_list[2][4],# system
                                                                            "type": "nvram",
                                                                            "keyword": bk_list[0]#bk_list[2][0]
                                                                          }


                                                                }
                                                    
                                                        
                                                        
                                                        
                                                        json_string = json.dumps(sub_path, ensure_ascii=True)
                                                        detailedOutput.write(json_string + '\n')
                                                        
                                                        
                                                    
                                                    
                                                    json_string = json.dumps(original_path, ensure_ascii=True)
                                                    detailedOutput.write(json_string + '\n')
                                                    detailedOutput.close()
                                                    printed_candiate_counter+=1

                                            except Exception as e:
                                                print("error - > ",e)
                                                continue
                                                print("error - > ",e)
                                                raise e
                                                #continue
                                        #keyword not in data_dict
                                        #"acosNvramConfig_read",
                                        if (not flag)  and (taint_source in ["webGetVarString","cJSON_GetObjectItem","websGetVar","sub_42af24",'sub_42a978',"get_cgi","fgets"] or taint_source in survived_taint_sources):# not in SOURCES ):
                                            mising_keyword_Number+=1
                                            #print(line)
                                            #print("~~~~~~~~~~~~~~~~~~~~~~~~~~~")
                    
                                        
                                

                        except Exception as e:
                            continue
                            print(e," ")#,conditions ,"#### ",parts)
                            print(elements)
                            raise e
                            continue
                            
                #emtaint_finding=len(set(buffer_overflow_list))+ len(set(command_exec_list))
                unique_len=len(unique_match_list)
                clean_candidates=direct_Number+indirect_Number
                if clean_candidates==0:
                    continue
                print(f'sanitization_verified= {sanitization_verified_counter} ,Matach_counter = {Matach_counter}, {unique_len}   {result_file}  {chosen_file}={line_number}  {binarySampleName}  checking_time_Counter={checking_time_Counter}  Mayb_Sanitized_Counter={Mayb_Sanitized_Counter}' )
                csv_file.write(f'{binarySampleName}, {chosen_file}, {line_number}, {unique_len}, {result_file}, {checking_time_Counter}, {sanitization_by_comparison_to_constatnt_Counter}, {sanitization_by_function_Counter} ,{Mayb_Sanitized_Counter},{direct_Number},{indirect_Number}, {clean_candidates}, {allerts_Number}, {mising_keyword_Number},{binarySampleName},{interProcedural},{CI_counter},{BoF_counter},{transitive_counter}\n')#
                
                #backTracking
                
                print("allerts_Number={3} , direct_Number={0}  , indirect_Number={1}  , All_bugs= {2} , interProcedural= {5} , mising_keyword_Number={4}".format(direct_Number,indirect_Number, direct_Number+indirect_Number, allerts_Number, mising_keyword_Number, interProcedural) )
                layered_csv_file.write("{5}, {3} , {0}  , {1}  , {2} , {6} , {4} , \n".format(direct_Number,indirect_Number, direct_Number+indirect_Number, allerts_Number, mising_keyword_Number,binarySampleName,interProcedural) )
                #layered_csv_file.close()
                #csv_file.close()
                
                #continue
                #break
                
csv_file.close()
missed_file.close()
#myfile.close()
layered_csv_file.close()
print("all_casses ->", all_casses)
detailedOutput.close()

