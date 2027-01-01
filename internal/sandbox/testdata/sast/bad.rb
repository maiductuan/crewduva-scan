eval(params[:a])
system("ping #{params[:h]}")
Marshal.load(params[:d])
User.where("name = '#{params[:n]}'")
