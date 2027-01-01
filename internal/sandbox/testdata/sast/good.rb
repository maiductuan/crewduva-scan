system("ls")
YAML.safe_load(data)
User.where("name = ?", params[:n])
User.where(name: params[:n])
