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
    return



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
    Finding_dict={}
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
            function_contianing_Sink  = elements[7].split(":")[1].strip()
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
                    #all_paths_file.write(f'{fn},{index},{line_number},{checking_time},{taint_source},{Sink_name},{path_type},{b0},{b1},{file},{target_name},{source_insr_addr},{sink_insr_add}\n')
                        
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
            fail2captureConditionsTime= int(elements[12].split(":")[1].strip())
            #fail2captureConditionsTime=int(elements.iloc[12].split(":")[1].strip())
            error_messges_str = elements[13].split(":")[1].strip() if len(elements[13].strip()) > 0 else ""
            # str_length_visited_function 
            str_length_visited_function = elements[14].split(":")[1].strip()
            # path= : 0x17380#0x17380#0x1719c#0x17178 , keyword: SERVER_ID  

            #if keyword == "empty_function_parameter" or keyword == "empty_global" or keyword == "not_static_string":
            #    continue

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

            for sani_fun in ["atoi", "strcmp", "strncmp", "acosNvramConfig_match"]:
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
            #print(e)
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
    #json_file=open(f'/home/jovyan/firmware_vr/{directory}/{sample_name}.json')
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
    
    
def print_Results_candidate(Result_directory):
    
    OurTool_Result_directory=f'{Result_directory}/'  
    csv_file=open(f'keywords_verified_Ci_BoF_{Result_directory}.csv',"w") 
    csv_file.write(f'Firmware, binary_file, Candidate_number, unique_Candidate, jsonfile,checking_time_Counter, sanitization_by_comparison_to_constatnt_Counter, sanitization_by_function_Counter, Mayb_Sanitized, direct_Number,indirect_Number,Clean_Candidates, allerts_Number, mising_keyword_Number,binarySampleName,interProcedural,CI,BoF,transitive_counter \n')

    
    all_casses=0

    
    for binarySampleName in os.listdir(OurTool_Result_directory):


                    #if binarySampleName !="Tenda_W20E_US_W20EV4.0br_V15.11.0.6_1068_1546_841_CN_TDC.bin":#"NetGear_XR300_XR300-V1.0.3.38_10.3.30.chk": #"R7000P-v1.3.0.8":
                    #    continue
                    #print("TATA",binarySampleName)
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
                        #print(myfile)
                        # Reading the CSV file into a DataFrame  # on_bad_lines  #error_bad_lines
                        myfile = pd.read_csv(myfile, header=None , on_bad_lines="skip")#, warn_bad_lines="False")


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
                                #print(e)
                                continue



                    # Get the three most common keywords, optionally set a threshold percentage
                    top_taint_sources = get_top_keywords(All_taint_sources, 3, threshold_percentage=20)  # 10% threshold

                    # Print the result
                    survived_taint_sources=[]
                    for keyword, count in top_taint_sources:
                        survived_taint_sources.append(keyword)
                        #print(f"{keyword}: {count}")    


                    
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
                    
                    get2set_dict=[]
                    '''
                    if binarySampleName in os.listdir("/home/jovyan/firmware_vr/Results/"):   
                        file_name="/home/jovyan/firmware_vr/Results/{0}/keyword_extract_result/detail/Prar_detail.result".format(binarySampleName)
                        extra_tokens_directory="extracted_keywords"
                    elif  binarySampleName in os.listdir("/home/jovyan/firmware_vr/satc_Results/"):
                        file_name="/home/jovyan/firmware_vr/satc_Results/{0}/keyword_extract_result/detail/Prar_detail.result".format(binarySampleName)
                        extra_tokens_directory="satc_extracted_keywords"
                    '''
                    extra_tokens_directory="extracted_keywords"
                    extra_tokens_dict=get_extra_tokens(binarySampleName,extra_tokens_directory)


                    data_dict=[]


                    all_paths_file=None
                    '''
                    csv_file_location="all_paths/"
                    all_paths_file=open(csv_file_location+"all_paths_"+binarySampleName+".csv","w")
                    all_paths_file.write(headers_name)
                    '''

                    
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

                        # Reading the CSV file into a DataFrame   #on_bad_lines   # error_bad_lines
                        myfile = pd.read_csv(myfile, header=None , on_bad_lines="skip")#, warn_bad_lines=False)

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

                                for sani_fun in ["atoi","strcmp","strncmp","stricmp","acosNvramConfig_match"] :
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

                                        
                                        if  checking_time >0 or sanitization_verified_Flag:
                                            sanitization_verified_counter+=1
                                            Not_Sanitized_flag=True

                                        if checking_time_Falg : 
                                            checking_time_Counter +=1
                                            Not_Sanitized_flag=True

                                        if Mayb_Sanitized_Flage :
                                            Mayb_Sanitized_Counter +=1
                                            Not_Sanitized_flag=True
                                            

                                        if sanitization_by_comparison_to_constatnt_Flag :
                                            sanitization_by_comparison_to_constatnt_Counter+=1
                                            Not_Sanitized_flag=True
                                        if  sanitization_by_function_Flag:
                                            sanitization_by_function_Counter+=1 
                                            Not_Sanitized_flag=True

                                        if length_flag:
                                            length_sanitization_counter+=1
                                            Not_Sanitized_flag=True

                                        if  not Not_Sanitized_flag :
                                            unique_match_list.append(addr)
                                            

                                            if (keyword in extra_tokens_dict) and ( taint_source  in survived_taint_sources or taint_source in ["sub_1d170","NK_query_entry_get","webGetVarString","cJSON_GetObjectItem","websGetVar","sub_42af24",'sub_42a978',"get_cgi","fgets"]):# or taint_source not in SOURCES ):# "getenv", # taint_sink in  SINKS :
                                                flag=keyword in extra_tokens_dict
                                                direct_Number+=1
                                                if interProcedural_Flag:
                                                    interProcedural+=1

                                                if ci_flag :
                                                    CI_counter+=1
                                                elif bof_flag:
                                                    BoF_counter+=1
                                                    #print(str_length_visited_function)#,elements)

                                                if binarySampleName =="R7000P-v1.3.0.8":
                                                    ddd=0
                                                    '''
                                                    print (flag  , " direct ", keyword, " --> ", result_file , "   ")
                                                    print("taint_source=",taint_source,"---",Sink_name, "----" , visited_fnctions, "-->",keyword)
                                                    print("--hh-----")
                                                    '''



                                            else:
                                                try:
                                                    flag,back_track_list=level_up(data_dict, get2set_dict,keyword,target_name,source_name,taint_source,taint_sink,extra_tokens_dict,survived_taint_sources)
                                                    if flag:
                                                        indirect_Number+=1
                                                        if len(back_track_list) >2:
                                                            transitive_counter+=1
                                                        if interProcedural_Flag:
                                                            interProcedural+=1
                                                        if ci_flag :
                                                            CI_counter+=1
                                                        elif bof_flag:
                                                            BoF_counter+=1


                                                        '''
                                                        print (" In_direct ", keyword,"-> ",d ," --> ", file , "   ") 
                                                        print("->", line)
                                                        print(back_track_list)
                                                        print("*************")
                                                        '''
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

                    

    csv_file.close()
    #myfile.close()
    
    

    
    
    
if __name__ == "__main__":
    
    print_Results_candidate(Result_directory="A_checkALL_AfterEmtaint_sanityCheck_inter_44_clinic")    
                                    

    
    