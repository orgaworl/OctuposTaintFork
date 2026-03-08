import os
import json


jsonFiles_directory="Emtaint_labeled_result_data/"
OurTool_Result_directory="octopus_over_emtaint_dataset_results/"
csv_file=open("OctopusTaint_compare2Emtaint.csv","w")
csv_file.write(f'Firmware, binary_file, Candidate_number, Octopustaint_finding, jsonfile, emtaint_finding, Percentage, checking_time_Counter, Mayb_Sanitized \n')


all_casses=0
for jsonfile in os.listdir(jsonFiles_directory):
                if not jsonfile.endswith("json"):
                    continue
                # excluded from test  because they have diffent base address. all address are diffent
                if jsonfile in ["R6400_v1_0_2_46.json"]:
                    continue
                
                    
                file_path=os.path.join(jsonFiles_directory,jsonfile)    
                with open(file_path, 'r') as file:
                    data = json.load(file)

                buffer_overflow_list=[]   
                command_exec_list=[]
                if "taint_0" in data:
                    for k,v in data["taint_0"]['buffer_overflow'].items():
                        addr=hex(int(k,16))
                        if addr not in buffer_overflow_list:
                            buffer_overflow_list.append(addr)
                        
                    for k in data["taint_0"]["command_exec"]:
                        addr=hex(int(k,16))
                        if addr not in command_exec_list:
                            command_exec_list.append(addr)  

                for k,v in data["taint_1"]['buffer_overflow'].items():
                    addr=hex(int(k,16))
                    if addr not in buffer_overflow_list:
                        buffer_overflow_list.append(addr)        

                   

                for k in data["taint_1"]["command_exec"]:
                    addr=hex(int(k,16))
                    if addr not in command_exec_list:
                        command_exec_list.append(addr)           

                if jsonfile=="dir825_vB210.json":
                    binarySampleName="dir825_v210"
                elif jsonfile=="DIR625B1_FW200B40.json":
                    binarySampleName="DIR652B1_FW200B40"
                elif os.path.isdir(OurTool_Result_directory+jsonfile[:-5]):
                    binarySampleName=jsonfile[:-5]
                elif  jsonfile =="NC260_v1_5_2.json":
                    binarySampleName="NC260_1.5.2"
                elif jsonfile=="R6400_v1_0_2_46.json":
                     binarySampleName  ="R6400-V1.0.1.46"
                elif jsonfile== "rv130_1_0_3_44.json":
                    binarySampleName="rv130_v44"
                elif jsonfile== "rv320_v4_4_20.json":
                    binarySampleName="rv320_v4_4_20"
                elif jsonfile== "US_AC9V1.0BR_V15_V15.03.05.14.json":
                    binarySampleName= "US_AC9V1.0BR_V15.03.05.14"
                elif jsonfile== "US_WH450AV1BR_V1.0.0.18.json":
                    binarySampleName= "US_WH450AV1BR_WH450A_V1.0.0.18"    

                elif jsonfile== "US_AC9V1.0BR_httpd_V15.03.05.14.json":
                    binarySampleName= "US_AC9V1.0BR_V15.03.05.14" 

                elif "US" in jsonfile:
                    aa= (jsonfile[:-5]).strip().split("_")
                    binarySampleName=aa[0]+"_"+aa[1]+"-"+".".join(aa[2:])

                else:
                    aa= (jsonfile[:-5]).strip().split("_")
                    binarySampleName=aa[0]+"-"+aa[1]+"."+".".join(aa[2:])
                    if binarySampleName.endswith("."):
                        binarySampleName=binarySampleName[:-1]
                    if "dir" in binarySampleName:
                        bb= binarySampleName.split("dir")
                        binarySampleName="DIR-"+bb[1]
                if not  os.path.isdir(OurTool_Result_directory+binarySampleName):
                    continue
                    print(jsonfile,"--> ",binarySampleName)               
    
                
                
                Matach_counter=0
                unique_match_list=[]
                checking_time_Counter=0
                Mayb_Sanitized_Counter=0
                
                for result_file in os.listdir( f'{OurTool_Result_directory}{binarySampleName}'):
                    if "error" in result_file  or ".ipynb_checkpoints" in result_file or "get2set" in result_file  or "visited" in result_file:
                        continue
                    #result_file= "Result_file.txt"
                    chosen_file=result_file
                    Finding_dict={}
                    myfile= open(f'{OurTool_Result_directory}{binarySampleName}/{result_file}' )
                    
                    
                    #for line in myfile:
                    line_number=0
                    for line_number,line in enumerate(myfile):
                        interProcedural_Flag=False
                        checking_time_Falg=False
                        Mayb_Sanitized_Flage=False

                        try:
                            elements=line.split(',')
                            
                            target_name=elements[1].split(":")[1].strip()
                            source_name= elements[2].split(":")[1].strip()
                            taint_source=elements[5].split(":")[1].strip()
                            Sink_name=taint_sink=elements[8].split(":")[1].strip()
                            checking_time= int(elements[9].split(":")[1].strip())
                            fail2captureConditionsTime=int(elements[12].split(":")[1].strip())
                            source_insr_addr= elements[3].split(":")[1].strip()
                            sink_insr_add  = elements[6].split(":")[1].strip()
                            function_contianing_Sink  = elements[7].split(":")[1].strip()
                            keyword=elements[-1].split(":")[1].strip()
                            
                            #if keyword== "empty_function_parameter" or  keyword== "empty_global":
                            #    continue
                            
                            
                            if checking_time >0  :
                                checking_time_Falg=True
                                
                            if  checking_time==-1 or fail2captureConditionsTime >0 :
                                Mayb_Sanitized_Flage=True

                            if function_contianing_Sink not in Finding_dict:
                                Finding_dict[function_contianing_Sink]=[Sink_name]
                            else:
                                Finding_dict[function_contianing_Sink].append(Sink_name)

                            path_type=3
                            visited_fnctions=elements[-3].split(":")[1].strip().split("#")
                            b0=b1=keyword#=elements[-1].split(":")[1].strip()
                            scnd_target_name=elements[7].split(":")[1].strip()
                            #print(sink_insr_add)
                            flag=False
                            addr= hex(int(sink_insr_add,16)  )
                            if addr in buffer_overflow_list:
                                flag=True
                                Matach_counter+=1
                                #print(addr)
                            elif addr in command_exec_list:
                                flag=True
                                Matach_counter+=1
                            
                            if not flag:
                                addr= hex(int(sink_insr_add,16)-4 )
                                if addr in buffer_overflow_list:
                                    flag=True
                                    Matach_counter+=1
                                    #print(addr)
                                elif addr in command_exec_list:
                                    flag=True
                                    Matach_counter+=1
                            if not flag:
                                addr= hex(int(sink_insr_add,16)+4 )
                                if addr in buffer_overflow_list:
                                    flag=True
                                    Matach_counter+=1
                                    #print(addr)
                                elif addr in command_exec_list:
                                    flag=True
                                    Matach_counter+=1
                                    
                            
                            
                            if not flag:
                                addr= hex(int(sink_insr_add,16)-3 )
                                if addr in buffer_overflow_list:
                                    flag=True
                                    Matach_counter+=1
                                    #print(addr)
                                elif addr in command_exec_list:
                                    flag=True
                                    Matach_counter+=1
                            
                            
                            if not flag:
                                addr= hex(int(sink_insr_add,16)-1 )
                                if addr in buffer_overflow_list:
                                    flag=True
                                    Matach_counter+=1
                                    #print(addr)
                                elif addr in command_exec_list:
                                    flag=True
                                    Matach_counter+=1
                                    
                            if flag:
                                if addr not in unique_match_list:
                                    unique_match_list.append(addr)
                                    if checking_time_Falg :
                                        checking_time_Counter +=1
                                    if Mayb_Sanitized_Flage :
                                        Mayb_Sanitized_Counter +=1
                                        
                                

                        except Exception as e:
                            #print(e)
                            continue
                emtaint_finding=len(set(buffer_overflow_list))+ len(set(command_exec_list))
                unique_len=len(unique_match_list)
                print(f' Ocotopus_Finding = {unique_len}, emtaint_finding={emtaint_finding}, percentage= {unique_len/emtaint_finding:.2f} ||  {jsonfile}  ->  {binarySampleName} || Sanitized={checking_time_Counter} , Mayb_Sanitized={Mayb_Sanitized_Counter}' )
                csv_file.write(f'{binarySampleName}, {chosen_file}, {line_number}, {unique_len}, {jsonfile}, {emtaint_finding}, {unique_len/emtaint_finding:.2f}, {checking_time_Counter}, {Mayb_Sanitized_Counter} \n')
                
                #continue
                all_casses+=len(unique_match_list)
                
csv_file.close()

myfile.close()
print("all_Matched incidients ->", all_casses)
